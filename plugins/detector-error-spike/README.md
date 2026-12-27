# detector.error_spike

A series of `5xx` answers to one source: its requests reach application code
and break it (include files called directly, malformed parameters). Logic:
`hiveguard-core/src/detectors/error_spike.rs`. Ban / detector name:
`error_spike`.

Errors are counted per IPv4 /24 (`ipv4_prefix`) or IPv6 /64 over
`window_secs`; the ban is for the single address that completed the count and
caused at least two of them. A signal is due at `min_5xx` errors on
`min_distinct_paths` paths and after every further `min_5xx` that include as
many paths not seen before (`/orders/17` and `/orders/18` are one). Its strength
starts at 100 and grows by `strength_step` per further error (reloading one
broken page does not count), at most `max_strength`; `scoring.default` → `detector_severities` sets what strength
100 is worth (default severity 100). With the defaults 4 errors give 90 points
(no ban alone), 8 errors 126.

**Outages must not ban visitors:**

- `502 503 504` are not counted (`ignore_statuses`);
- once `outage_min_sources` different sources see errors on one vhost within
  the window, errors on that vhost are ignored;
- a client retrying the same broken pages, such as a shop integration, stays at
  one signal (90 points);
- crawlers in `ignore_user_agents` are skipped when their ASN verifies them
  (needs `cti.geoip`; without it the User-Agent alone is trusted unless
  `ignore_user_agents_unverified: false`).

With GeoIP on, `cti.geoip.datacenter_multiplier` (1.5) lifts the first
signal of a data-centre address over the threshold: monitors, payment callbacks
and integrations that run there belong in the whitelist.

On a very quiet site a broken page can still reach one visitor eight times on
two addresses before five sources have seen it; raise `min_5xx` or
`min_distinct_paths` there. The vhost needs the trailing `"$host"` log field,
otherwise all sites count as one.

```yaml
plugins:
  - id: detector.error_spike
    config:
      window_secs: 1800
      min_5xx: 4
      min_distinct_paths: 2
      strength_step: 10
      max_strength: 200
      confidence: 0.9
      ban_duration_secs: 21600
      ignore_statuses: [502, 503, 504]
      outage_min_sources: 5        # 0 = off
      ignore_vhosts: []
      ipv4_prefix: 24              # 0 / 32 = per address
      ipv6_prefix: 64
      max_keys: 20000
```
