//! Canonical address forms.
//!
//! A dual-stack listener logs IPv4 clients as IPv4-mapped IPv6 addresses
//! (`::ffff:203.0.113.7`). Left as is, such an address misses IPv4 whitelist
//! entries, lands in the IPv6 nftables set (which never matches IPv4 packets)
//! and, aggregated to /64, puts every IPv4 client into one `::/64` key.
//! Everything that turns an address into a decision goes through these helpers.

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};

/// Narrowest IPv6 prefix that is still converted: `::ffff:a.b.c.0/120` is
/// the IPv4 /24. A wider mapped network stays IPv6, where it matches nothing;
/// converting it would turn an inert entry (e.g. one received from a peer,
/// whose IPv6 limit is /48) into a broad IPv4 ban.
const MIN_MAPPED_PREFIX: u8 = 96 + 24;

/// `::ffff:a.b.c.d` → `a.b.c.d`; every other address is returned unchanged.
/// The deprecated IPv4-compatible form (`::a.b.c.d`) is not converted.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// IPv4-mapped network → IPv4 network (`::ffff:a.b.c.d/128` → `a.b.c.d/32`,
/// `::ffff:a.b.c.0/120` → `a.b.c.0/24`). Mapped networks wider than /120 and
/// all other networks are returned unchanged.
pub fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else { return net };
    if v6.prefix_len() < MIN_MAPPED_PREFIX {
        return net;
    }
    match v6.addr().to_ipv4_mapped() {
        Some(v4) => Ipv4Net::new(v4, v6.prefix_len() - 96).map_or(net, IpNet::V4),
        None => net,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn mapped_address_becomes_ipv4() {
        let ip: IpAddr = "::ffff:100.64.1.2".parse().unwrap();
        assert_eq!(canonical_ip(ip), "100.64.1.2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn other_addresses_are_unchanged() {
        for s in [
            "100.64.1.2",
            "2001:db8::1",
            "::1",
            "::",
            "::100.64.1.2",
            "64:ff9b::6440:102",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert_eq!(canonical_ip(ip), ip, "{s}");
        }
    }

    #[test]
    fn mapped_host_and_subnet_become_ipv4() {
        assert_eq!(
            canonical_net(net("::ffff:100.64.1.2/128")),
            net("100.64.1.2/32")
        );
        assert_eq!(
            canonical_net(net("::ffff:100.64.1.0/120")),
            net("100.64.1.0/24")
        );
        assert_eq!(
            canonical_net(net("::ffff:100.64.1.128/121")),
            net("100.64.1.128/25")
        );
    }

    #[test]
    fn wide_mapped_networks_stay_ipv6() {
        // /96 would otherwise become 0.0.0.0/0, /104 a /8.
        for s in [
            "::ffff:0.0.0.0/96",
            "::ffff:100.0.0.0/104",
            "::ffff:100.64.0.0/112",
            "::ffff:100.64.0.0/119",
        ] {
            assert_eq!(canonical_net(net(s)), net(s), "{s}");
        }
    }

    #[test]
    fn non_mapped_networks_are_unchanged() {
        for s in [
            "100.64.1.0/24",
            "2001:db8::/64",
            "2001:db8::1/128",
            "::/0",
            "0.0.0.0/0",
        ] {
            assert_eq!(canonical_net(net(s)), net(s), "{s}");
        }
    }
}
