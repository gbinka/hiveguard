# detector.http_4xx_flood

Detects high-rate HTTP 4xx responses from a single source IP.

## Config example

```yaml
plugins:
  - id: detector.http_4xx_flood
    name: web-4xx
    config:
      threshold: 50
      window_secs: 60
      ban_duration_secs: 3600
      ignore_statuses: [499]   # default; [] counts every 4xx
      # ignore_paths: default list below; [] counts every path
```

`ignore_statuses` (default `[499]`): status codes that are never counted.
nginx logs 499 when the **client** closed the connection — a phone scrolling
an image gallery aborts dozens of downloads within a second, which banned
real visitors (2026-10-21: an iPhone with 102 × 499 in one second, an
academic network close behind). 444 (nginx dropped the connection on
purpose) is still counted. Events without `status_code` are counted as
before. The key needs a binary from 2026-10-22 or later (older binaries
reject it).

`ignore_paths`: prefixes of the **normalised** path (query cut, `//`
merged, one percent-decode, dot segments resolved; case-insensitive) whose
4xx are not counted. Default:

`/apple-touch-icon` `/favicon.ico` `/browserconfig.xml` `/site.webmanifest`
`/.well-known/apple-app-site-association` `/.well-known/assetlinks.json`
`/.well-known/traffic-advice`

These are files browsers and apps request on their own and many sites do not
have: Safari / iOS asks for several `/apple-touch-icon*.png` variants per page
view, so a few colleagues behind one NAT address (an academic network,
2026-10) produced a 404 burst and a ban. `/.well-known/` as a whole is **not**
ignored — scanners probe it (`/.well-known/core.php`, ACME leftovers) — only
the listed app-association files. A list in the config **replaces** the
defaults (entries must start with `/`); `[]` counts every path. The ignore
applies to this detector only: `path_probe`, `webshell_probe` and the other
detectors still see the requests. Needs a binary from release 20261022
follow-up or later (older binaries reject the key).

Signal weight: severity 120 × confidence 0.85 = 102, i.e. **one signal bans**
under the default `scoring.default` threshold (100). Before 2026-10 the
confidence was 0.8 (= 96), so the detector needed a second signal in the
scoring window and most floods (e.g. the WordPress `batch/v1` exploit wave)
were never banned by it alone.

## Memory bound and IPv6 aggregation

- `max_tracked_ips` (default `50000`): cap of sources tracked at once.
  Sources whose newest event left the window are swept every 4096 counted
  events; when the map is full (and a sweep, at most once per second, frees
  nothing) new sources are not counted until room frees up (fail-open).
  Before this key existed the per-source map had no limit and was never
  pruned, so one request from each address of a botnet (or of a rotating
  IPv6 /64) stayed in memory for good.
- `ipv6_prefix` (default `64`): IPv6 sources are counted per /64 and the
  signal (and so the ban) covers that /64, so rotating addresses inside one
  /64 does not reset the counter. `0` or `128` = per address (the previous
  behaviour); otherwise `48..128`. IPv4 is always per address.

Both keys need a binary from the 2026-11 audit fixes or later: older binaries
reject them (`additionalProperties: false`) and the daemon exits with code 1,
so deploy the binary first, then the config.
