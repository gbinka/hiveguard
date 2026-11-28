# detector.timing

Detects bot-like request cadence from low inter-arrival-time variance.

## YAML

```yaml
plugins:
  - id: detector.timing
    name: timing-main
    config:
      window_secs: 60
      min_samples: 10
      stddev_threshold_ms: 50.0
```

## Config fields

- `window_secs`: rolling timing window in seconds.
- `min_samples`: minimum events required before evaluation.
- `stddev_threshold_ms`: max stddev considered bot-like.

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

Each source keeps only its last `4 × max(min_samples, 2)` timestamps (the
stddev is computed over those), so a single fast client can no longer make
the per-event stddev computation grow with its request rate.
