# detector.campaign

Cross-IP **login campaign** detector: distributed low-and-slow credential
stuffing where a proxy pool spreads `POST /wp-login.php` over thousands of IPs
(a few requests per IP per day, every response `200`). Per-IP detectors
(`http_login_bruteforce`, `http_4xx_flood`, `http_flood`) are blind to it.

Logic: `hiveguard-core/src/detectors/campaign.rs`. Ban/detector name in
`/api/bans[].source`: `detector:campaign`.

## How it works

Requests whose method is in `methods` and whose path (query ignored,
case-insensitive prefix) is in `paths` are grouped by a **fingerprint**:

- `UA + method + endpoint` (always on);
- `vhost + method + endpoint` (only when `vhost_min_distinct_ips > 0`; needs the
  trailing `"$host"` field in the nginx log — `source.file.nginx` exposes it as
  `metadata.vhost`).

When one fingerprint reaches `min_distinct_ips` distinct IPs **and**
`min_requests` requests inside `window_secs`, the campaign becomes **hot** for
`hot_secs` (extended by every new hit):

- every IP seen in the window is banned retroactively (`retro_ban`, at most
  `max_retro_bans`, drained `retro_batch` per processed event so a 400-IP
  campaign does not stall the pipeline with 400 consecutive nft syncs);
- every new IP with that fingerprint is banned on its first hit while hot —
  with the full `ban_duration_secs` for a *tool* fingerprint (`Goosee-Audit/1.0`,
  `python-requests/…`, empty UA), see "shared fingerprints" below for stock
  browser User-Agents and the vhost key.

Bans are host-scoped (`/32`, `/128`) — never subnets. Signal severity 200 ×
confidence 0.9 = 180, i.e. one signal is enough for `scoring.default`
(threshold 100). Whitelisted IPs are protected by the pipeline as usual.

Protections against false positives:
- `ignore_redirects` (default true): `3xx` is skipped; a successful WordPress
  login answers `302`, so real users who log in correctly are never counted.
- `ignore_user_agents` (case-insensitive substrings), default
  `Googlebot, bingbot, Jetpack, WordPress/, UptimeRobot`
  (`WordPress/` = the site's own loopback / cron). `extra_ignore_user_agents`
  appends without retyping the defaults — add your own uptime monitor's UA there.
  Since 2026-11 a match only exempts a **verified** source: when the event
  carries the GeoIP ASN (`cti.geoip`, metadata `geo_asn`), the ASN must be in
  `ignore_user_agents_asns` (default `15169` Google, `8075` Microsoft, `13238`
  Yandex, `714` Apple, `2635` Automattic/Jetpack); a copied `Jetpack` UA from a
  hosting ASN is counted like any other. An empty `ignore_user_agents_asns`
  restores the plain substring match. Without GeoIP enrichment nothing can be verified, so by default
  (`ignore_user_agents_unverified: true`) the substring alone still exempts —
  the list then remains a bypass for anybody who copies the string. Enable
  `cti.geoip` (ASN database) to close it, or set
  `ignore_user_agents_unverified: false` where no listed service is used.
  Services outside those ASNs (UptimeRobot, your own monitor) need their ASN
  added to `ignore_user_agents_asns`, or their addresses in the whitelist.
- `ignore_vhosts`: vhosts never counted.
- **Shared fingerprints** (since 2026-11). A failed WordPress login answers
  `200` like an attack, and since Chrome's UA reduction millions of real users
  send byte-identical browser strings. While a campaign keyed on such a string
  (`Mozilla/5.0 (…) … Chrome/…|Firefox/…|Safari/…|Edg/…|OPR/…`) — or any vhost
  key — is hot, a participant seen fewer than `participant_min_requests`
  (default 2) times in the window gets only `single_hit_ban_secs` (default
  3600, capped at `ban_duration_secs`); its next attempt during the hot period
  (e.g. after that short ban expired) gets the full `ban_duration_secs`. The
  same grading applies to retro bans. A real user who mistypes a password once
  therefore loses at most an hour, and an attacker can no longer turn a hot
  browser fingerprint into 24 h replicated bans of ordinary visitors with one
  failed login each. Tool fingerprints keep the full ban on the first hit.
  `participant_min_requests: 1` restores the old behaviour.

Memory: `max_keys` fingerprints (LRU-ish eviction, hot keys kept), each with at
most `max_hits_per_key` remembered hits; flagged sets ≤ 50k IPs per campaign;
retro queue ≤ 20k. Only matching requests (login POSTs) create state.

## YAML

```yaml
plugins:
  - id: detector.campaign
    config:
      paths: ["/wp-login.php", "/xmlrpc.php"]   # default
      methods: ["POST"]                          # default
      window_secs: 1800                          # default
      min_distinct_ips: 20                       # default
      min_requests: 30                           # default
      hot_secs: 21600                            # default (6 h)
      ban_duration_secs: 86400                   # default (24 h, still replicates to peers)
      extra_ignore_user_agents: []
      ignore_user_agents_asns: [15169, 8075, 13238, 714, 2635]  # default; [] = no ASN check
      ignore_user_agents_unverified: true        # default; false = no exemption without geo_asn
      participant_min_requests: 2                # default; 1 = full ban on first hit (old)
      single_hit_ban_secs: 3600                  # default; shared-fingerprint single attempt
      ignore_vhosts: []
      ignore_redirects: true
      vhost_min_distinct_ips: 0                  # 0 = off
      retro_ban: true
      max_retro_bans: 2000
      retro_batch: 32
      max_keys: 5000
      max_hits_per_key: 4096
```

All keys are optional. `ignore_user_agents` *replaces* the default list.
`ignore_user_agents_asns`, `ignore_user_agents_unverified`,
`participant_min_requests` and `single_hit_ban_secs` exist since 2026-11: an
older binary rejects them (unknown key → daemon exits with code 1), so deploy
the binary before the config.

## Pipeline contract

This is the first detector that returns several signals per event
(`DetectorPlugin::process_multi`, default-implemented for all other
detectors). The pipeline attaches the event's GeoIP data (and the datacenter
severity multiplier) only to signals/bans about the event's own source IP.
