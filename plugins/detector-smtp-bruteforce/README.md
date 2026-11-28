# detector.smtp_bruteforce

Detects repeated SMTP auth failures from one source IP.

## YAML

```yaml
plugins:
  - id: detector.smtp_bruteforce
    name: mail-auth-bf
    config:
      threshold: 5
      window_secs: 300
      ban_duration_secs: 86400
```

## Config fields

- `threshold`: auth failure threshold.
- `window_secs`: sliding window in seconds.
- `ban_duration_secs`: suggested ban duration in seconds.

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
