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

## Identity mixing (2026-12-25)

Current agentic attack frameworks no longer send a User-Agent of their own:
they draw one of about twenty real desktop browser strings per request. Twenty
identities never reach `ip_min_user_agents` quickly, and smaller pools never
do. The address-level identity-mixing test therefore looks at behaviour:

- at least `mix_min_user_agents` (5) distinct **browser** User-Agents
  (declared bots, fetchers and headless browsers do not count),
- in at least `mix_min_requests` (8) requests,
- to at least `mix_min_paths` (5) distinct paths (query ignored),
- while at most `mix_max_referer_ratio` (0.1) of the address's requests carry
  a Referer and at most `mix_max_asset_ratio` (0.1) fetch a stylesheet,
  image, font or media file (scripts do not count: reading a site's
  JavaScript is reconnaissance).

People behind one NAT do show several browsers, but every page they open
pulls assets and sends Referers, so both shares are far above the limits;
several people opening one mailed document give one path.

Documents (pdf, docx, odt, zip, ...) count like assets: a class or an office
behind one address opening files linked from a mail sends no Referer and loads
no page, and is not what this test is about.

What the hit does depends on how the site answered the address:

- at least `mix_min_error_ratio` (0.1) of its requests answered with a client
  error, on at least `mix_min_error_paths` (3) different paths: a tool feeling
  its way around. **Ban** (`ban_duration_secs`). Client error = 4xx other than
  429 (we slowed it down) and 499 (it hung up); 5xx never counts, so an outage
  cannot ban whoever happens to be crawling.
- served what it asked for: a crawler in disguise. Large platforms run such
  crawlers from their own address space, next to the declared fetcher that
  builds link previews, so banning them outright has side effects. The address
  gets one **scored signal** per window (`mix_score_severity` 100 = 80 points,
  below the ban threshold) that bans together with any other evidence inside
  the scoring window (a reconnaissance hit, login failures, a 4xx burst), and
  the ban follows at once if the error conditions are met later.

The scored signal is sent at most once per `window_secs`, and never more often
than every 35 minutes, because the scoring engine adds up every signal it is
given and two of them (160 points) would be a ban on this evidence alone. That
holds as long as `scoring.default` `accumulation_window_secs` is not longer
than both `window_secs` and 35 minutes (defaults: 1 h and 35 min against a
scoring window of 20-30 min).

Precondition: the test reads the access log, so the log must record the
Referer and the requests for page assets. Where a site's assets are not in the
log (`access_log off` for static files, assets served by a CDN or another
host) every visitor looks like a client that loads none; the error conditions
still protect people there, but the scored signal would go to ordinary shared
addresses: set `mix_min_user_agents: 0` on such a host.

Limits: the test is easy to slip past for a tool that knows it (a Referer on
every fifth request is enough), and the counters cover everything the address
sent, so a busy shared address dilutes a tool behind it. It is a tripwire for
the default behaviour of the frameworks, not a wall.

`mix_min_error_ratio: 0` with `mix_min_error_paths: 0` bans every
identity-mixing address; `mix_min_user_agents: 0` switches the test off.

## Known limits

- A scraper with a small UA pool (a few strings reused in turn) has a low
  share; the identity-mixing test above catches it when the pool is made of
  browser strings and it behaves like a tool. A pool of fewer than
  `mix_min_user_agents` strings, or one that also fetches page assets and
  sends Referers, is left to `campaign` / `distributed_scan`.
- Identity mixing looks at one address. A tool that also changes its address
  every few requests (a residential proxy pool) stays below every per-address
  threshold; what answers it is a challenge in the web server while
  `distributed_scan` / `distributed_crawl` report an attack state.
- A busy shared egress (Tor exit, large CGNAT block) whose users all hit the
  site within one hour can reach the thresholds; whitelist such networks or
  raise `subnet_min_user_agents`.
- State is in memory: a restart forgets the counters.
