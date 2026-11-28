# detector.http_auth_failure

Bans sources that collect many HTTP authentication failures — by default
`401` responses. Built for HTTP Basic Auth credential stuffing (a `GET` with an
`Authorization` header answered `401`), which neither
`detector.http_login_bruteforce` (POSTs to login forms) nor
`detector.http_4xx_flood` (one global 4xx threshold tuned for crawlers) stops
in time.

Opt-in: the detector runs only when listed under `plugins:`.

```yaml
plugins:
  - id: detector.http_auth_failure
    config:
      statuses: [401]          # default; add 407 for a forward proxy
      threshold: 10            # failures per source within window_secs; 0 = off
      window_secs: 600
      ban_duration_secs: 86400
      paths: []                # optional path prefixes, e.g. ["/admin"]; [] = all
      vhosts: []               # optional, e.g. ["panel.node-a.example.org"]; [] = all
      ipv6_prefix: 64          # IPv6 counted/banned per /64 (0 = per address)
```

- Signal: severity 180 × confidence 0.9 (bans on its own), detector name
  `http_auth_failure`, `/32` (IPv6 `/64`).
- Rotating addresses: `http_auth_failure` is in `scoring.default`'s default
  `escalation_detectors`, so 4 banned addresses of one /24 within an hour
  escalate to a 6 h ban of the /24 (see `plugins/scoring-default/README.md`).
  For slow rotation give this detector a longer escalation window with
  `subnet_escalation_overrides: {http_auth_failure: {window_secs: 86400}}`
  there, and/or enable the subnet tier below.
- Evidence (2026-10): 9.9k `401`s from 303 addresses, sessions of 64 attempts
  in 2–5 min per address. With 10 / 600 s each session is stopped after ~20 s.
- `vhosts` needs the vhost logged last in the nginx line (`metadata["vhost"]`);
  events without a vhost never match a non-empty list.
- `threshold: 0` turns off only the per-source count; the detector is inert
  when every tier below is off as well.

## Rotating addresses: subnet tier (off by default)

Evidence (2026-11): 6.2k `401`s in 7 days from 790 addresses in 218 /24s.
Every address made **exactly 10 tries in ~40 s** and left, so the per-source
rule (10 / 600 s) banned it on its last try. The next address of the same /24
arrived about every **2 h**, so `scoring.default`'s subnet escalation (4
banned hosts in 1 h) never fired; two /24s delivered 600 and 558 tries.

The subnet tier counts failures per IPv4 /24 (IPv6 /64) over a long window
and bans the whole subnet once it reaches `subnet_threshold` failures from at
least `subnet_min_distinct_ips` addresses:

```yaml
      subnet_threshold: 15            # 0 / absent = off (default)
      subnet_window_secs: 86400       # default 24 h
      subnet_min_distinct_ips: 2      # default 3
      subnet_ban_duration_secs: 86400 # default: ban_duration_secs
      subnet_v4_prefix: 24            # default 24; 0 = no IPv4 aggregation; 16..32
      subnet_v6_prefix: 64            # default 64; 0 = no IPv6 aggregation; 48..128
```

With the values above the replayed pattern is stopped on the 5th try of the
second address (15 tries instead of 600 for the largest /24). The signal's
`source_ip` is the truncated subnet (`100.64.75.0/24`), severity 180 × 0.9,
so the scoring engine bans the subnet; the member address still gets its own
per-source signal on the same event, so a subnet signal dropped by the
whitelist (a whitelisted address inside the /24) or by `scoring.default`'s
`subnet_escalation_exclude` (Cloudflare by default) costs nothing.

**Anonymous failures do not count** for the subnet tier: a browser's first
request to a Basic-Auth area carries no credentials and is answered `401`
(`$remote_user` `-`). Without that rule the visitors of one office or campus
/24 would add up over 24 h. Events from sources that do not log `remote_user`
(other formats) are counted. Bearer-token `401`s also log `-` and are
therefore counted per source only.

False positives: a /24 whose legitimate users mistype the Basic-Auth password
`subnet_threshold` times a day from `subnet_min_distinct_ips` addresses —
unlikely at 15 / 24 h, but scope the detector with `paths`/`vhosts` and
whitelist known networks. Peers replicate subnet bans up to a /24 (v4) / /48
(v6).

## Distinct usernames (off by default)

Credential stuffing tries a different username on almost every attempt (803
distinct usernames in the 7 days above); a person retries one or two. nginx
logs the Basic-Auth user as `$remote_user` (`metadata["remote_user"]`, see
`plugins/source-file/README.md`):

```yaml
      distinct_users_threshold: 4            # per source within window_secs; 0 = off
      subnet_distinct_users_threshold: 8     # per subnet within subnet_window_secs
                                             # (needs subnet_min_distinct_ips addresses); 0 = off
```

A source trying 4 different usernames within `window_secs` is banned on the
4th (instead of the 10th failure); usernames are compared exactly (case
matters, as in htpasswd) and never appear in the ban reason. Only hashes of
the names are kept (at most `threshold × 4 + 16` per key).

## False positives

- API clients and apps with an expired or wrong token get `401` on every
  poll; a mobile app behind carrier NAT can then ban a CGNAT address for
  everyone behind it. Restrict the detector with `paths` / `vhosts` to the
  Basic-Auth-protected area and whitelist known integrations (whitelisted
  sources are never banned).
- WordPress REST answers `401` to unauthenticated `/wp-json/` calls; plugins
  polling it from the browser can produce several per minute. Again, scope
  with `paths` / `vhosts` on such sites.
- A person mistyping a Basic Auth password produces a handful of `401`s,
  well below 10 in 10 minutes. Browsers send the first request without
  credentials (one `401`, then the prompt).

Memory: at most `threshold` 4-byte timestamps per source; the subnet tier at
most `subnet_threshold × 4 + 64` (time, address) pairs per subnet; idle keys
swept and each map capped at 200 000 keys.
