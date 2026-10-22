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
- Evidence (2026-10): 9.9k `401`s from 303 addresses, sessions of 64 attempts
  in 2–5 min per address. With 10 / 600 s each session is stopped after ~20 s.
- `vhosts` needs the vhost logged last in the nginx line (`metadata["vhost"]`);
  events without a vhost never match a non-empty list.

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

Memory: at most `threshold` 4-byte timestamps per source, idle sources swept.
