# detector.webshell_probe

Detects **webshell / backdoor filename probing**: a scanner requesting many
distinct random-looking PHP files (`/0.php`, `/bro.php`, `/scx.php7/`,
`/wp-content/plugins/hellopress/wp_filemanager.php`, `/3PJcpMFsD8B.php`, …),
slowly and often twice (http → 301, https → 404). Works **regardless of the
status code**, so catch-all vhosts that answer `200` for every path do not
hide the probe. `path_probe` only knows a fixed list; the rate detectors never
trip on ~1 request per minute.

Logic: `hiveguard-core/src/detectors/webshell_probe.rs`. Ban/detector name:
`webshell_probe`.

## Scoring

Per source IP, over a sliding `window_secs`, each **distinct** PHP-like path
(`.php`, `.php3`–`.php9`, `.phtml`, `.phar`, `.pht`, `.phps`; query string and
trailing `/` ignored) that is **not** a legit entry point scores:

| feature | points |
|---|---|
| base, response not 2xx | 1.0 |
| base, response 2xx | 0.5 |
| empty User-Agent (`-`) | +1.0 |
| unusual extension (`.php7`, `.phtml`, `.PhP`) or trailing `/` | +1.5 |
| random/shell-like name (all digits, ≥8 chars mixed case+digits, `wso`, `alfa`, `filemanager`, `shell`, …) | +1.0 |
| under `/wp-content/uploads/` | +2.0 |
| same path probed by ≥ `shared_path_min_ips` other IPs (see below) | +1.0 |

Fires when distinct paths ≥ `min_distinct_paths` **and** score ≥
`score_threshold`, then resets the IP. A repeated path is counted once.

**Shared bonus.** A path counts as shared when ≥ `shared_path_min_ips`
other IPs probed it inside `window_secs`. It then stays a known *campaign
path* for `shared_path_memory_secs` (default 72 h, refreshed while the
campaign continues), and an IP that was signalled keeps counting for every
path it probed for that long. Reason: banned campaign members disappear from
the log (firewall drop, `/24` subnet escalation, longer repeat-offender
bans), so the IP list of a path would otherwise empty out and the next IP
walking the same probe list hours later would miss the bonus. A single
earlier prober never makes a path shared. `0` (or anything below
`window_secs`) restores the old window-only behaviour.

Legit paths (default, replace with `legit_paths` or append with
`extra_legit_paths`):
`/index.php` (exact), basenames `wp-login.php wp-cron.php xmlrpc.php
wp-comments-post.php wp-signup.php wp-activate.php wp-trackback.php
wp-links-opml.php wp-mail.php` at any depth outside `/wp-content/`, and any
path containing `/wp-admin/`, `/wp-json/`, `/wp-includes/js/tinymce/`.
Rule syntax: `/dir/` = segment anywhere, `/x.php` = exact path, `x.php` =
basename.

Crawlers are skipped by UA substring (`ignore_user_agents`, default Googlebot,
bingbot, YandexBot, DuckDuckBot, Applebot; `extra_ignore_user_agents` appends)
— since 2026-11 only when the source is verified: with GeoIP enrichment
(`cti.geoip`, metadata `geo_asn`) the ASN must be in `ignore_user_agents_asns`
(default `15169` Google, `8075` Microsoft, `13238` Yandex, `714` Apple, `2635`
Automattic; `[]` = plain substring match), so a scanner copying the Googlebot
UA is scored like any other. Without GeoIP enrichment nothing can be verified, so by default
(`ignore_user_agents_unverified: true`) the substring alone still exempts —
the list then remains a bypass for anybody who copies the string. Enable
`cti.geoip` (ASN database) to close it, or set
`ignore_user_agents_unverified: false` where no listed service is used.
Both keys are new: deploy the binary before a config that uses them.
A legacy non-WordPress
PHP site can be excluded with `ignore_vhosts` (needs the `"$host"` field in the
nginx log). A visitor with a browser UA browsing a legacy PHP site scores 0.5
per page, i.e. needs 24 distinct pages in the window to reach 12.

Memory: ≤ `max_tracked_ips` IPs × ≤ 256 paths, ≤ `max_tracked_paths` shared
path entries; expired state swept every 4096 matching events, oldest 10 %
evicted when full. Only PHP-like non-legit requests create state.

## YAML

```yaml
plugins:
  - id: detector.webshell_probe
    config:
      window_secs: 21600        # default 6 h
      min_distinct_paths: 6     # default
      score_threshold: 12       # default
      ban_duration_secs: 259200 # default 72 h
      extra_legit_paths: []
      extra_ignore_user_agents: []
      ignore_user_agents_asns: [15169, 8075, 13238, 714, 2635]  # default; [] = no ASN check
      ignore_user_agents_unverified: true   # default; false = no exemption without geo_asn
      ignore_vhosts: []
      shared_path_min_ips: 3    # default, 0 = off
      shared_path_memory_secs: 259200 # default 72 h: campaign paths / banned probers keep counting
      max_tracked_ips: 50000
      max_tracked_paths: 20000
      ipv6_prefix: 64           # default; IPv6 counted/banned per /64 (0/128 = per address)
```

`ipv6_prefix` (default 64, allowed `0` or `48..128`): IPv6 probes are counted
per /64 and the ban covers the /64, so a prober rotating addresses inside its
/64 accumulates one score. IPv4 stays per address.
