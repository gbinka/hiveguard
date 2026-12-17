# detector.ua_rotation

Bans addresses and subnets that send a **new User-Agent with almost every
request**: scrapers that rotate a list of browser UA strings behind a block of
proxy addresses so that no fingerprint repeats (per-UA detectors such as
`campaign` or the `(vhost, UA)` groups of `distributed_scan` never see two
requests of one fingerprint).

Logic: `hiveguard-core/src/detectors/ua_rotation.rs`. Ban/detector name in
`/api/bans[].source`: `detector:ua_rotation`.

## Why it works

A real client sends many requests with one User-Agent (page, assets, XHR,
next page), and current browsers report frozen, shared UA strings, so even a
busy NAT or a mobile-carrier /24 yields few distinct strings per request.
Scrapers of this kind send a new UA with every one or two requests, often only
a few requests per address and hour, while a large declared crawler uses a
handful of UAs for thousands of requests from one subnet. Replays of real
access logs with the default thresholds flagged only scrapers and scanners.

## How it works

Every HTTP event (`HttpRequest`, `Http4xx`, `Http5xx`) counts towards two keys:

- **address level** — IPv4 /32, IPv6 `ipv6_prefix` (default /64): fires when
  the key has at least `ip_min_user_agents` (15) distinct UAs **and**
  `distinct UAs / requests >= ip_min_ratio` (0.4); bans the key for
  `ban_duration_secs` (6 h).
- **subnet level** — `/subnet_v4_prefix` (24) or `/subnet_v6_prefix` (48):
  at least `subnet_min_user_agents` (20) distinct UAs from at least
  `subnet_min_addresses` (3) addresses **and** a share of at least
  `subnet_min_ratio` (0.3); bans the subnet for `subnet_ban_duration_secs`
  (6 h). This is the level that catches the slow form above (each address a
  few requests an hour).

Counting spans two generations of `window_secs` (default 3600), i.e. between
1 and 2 hours. After a key fires it is quiet for one window. Severity 150 ×
confidence 0.8 = 120, so with `ban_severity_threshold: 100` one signal bans.
The scoring engine drops signals that overlap the whitelist: a subnet with a
whitelisted address in it is never banned. Bans of ≤ 24 h and ≤ /24 replicate
to cluster peers like any detector ban; add `ua_rotation` to
`trust.local_only_detectors` to keep them local.

Memory: at most `max_keys` (50 000) keys per level, at most
`max_tracked_user_agents` (128) UA hashes per key and generation; a full map
evicts the least recently seen entry of a sample.

## Configuration

```yaml
  - id: detector.ua_rotation
    config: {}            # defaults as above
    # config:
    #   window_secs: 3600
    #   ip_min_user_agents: 15
    #   ip_min_ratio: 0.4
    #   subnet_min_user_agents: 20
    #   subnet_min_addresses: 3
    #   subnet_min_ratio: 0.3
    #   subnet_v4_prefix: 24
    #   subnet_v6_prefix: 48
    #   ipv6_prefix: 64
    #   ban_duration_secs: 21600
    #   subnet_ban_duration_secs: 21600
    #   severity: 150
    #   ignore_user_agents: []     # case-insensitive substrings
    #   ignore_vhosts: []          # exact, needs the trailing "$host" log field
    #   max_keys: 50000
    #   max_tracked_user_agents: 128
```

Set `ip_min_user_agents: 0` or `subnet_min_user_agents: 0` to switch a level
off. Offline replay of an access log export:
`cargo run --release -p hiveguard-core --example ua_rotation_replay -- requests.tsv`.

## Known limits

- A scraper with a small UA pool (a few strings reused in turn) has a low
  share and is not caught; `campaign` / `distributed_scan` see it instead.
- A busy shared egress (Tor exit, large CGNAT block) whose users all hit the
  site within one hour can reach the thresholds; whitelist such networks or
  raise `subnet_min_user_agents`.
- State is in memory: a restart forgets the counters.
