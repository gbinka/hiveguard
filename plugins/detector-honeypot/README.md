# detector.honeypot

High-confidence detector for accesses to trap endpoints.

## YAML

```yaml
plugins:
  - id: detector.honeypot
    name: web-honeypot
    config:
      paths: ["/backup.sql", "/db-dump.sql"]
      ban_duration_secs: 86400
      severity: 250
```

## Config fields

- `paths`: honeypot endpoint list.
- `ban_duration_secs`: optional ban duration hint in seconds.
- `severity`: signal severity (minimum enforced by legacy detector).

## Behaviour notes (2026-11-27)

- `ban_duration_secs` is now honoured: the signal asks for exactly that ban
  (before, every hit got `scoring.default`'s `default_ban_duration_secs`,
  24 h, whatever was configured). Unset = the scoring default. Bans longer
  than 24 h are not replicated to cluster peers.
- 5xx answers count too (a trap path proxied to a failing backend).
- `ipv6_prefix` (default 128; e.g. 64) bans the whole prefix for IPv6 clients
  that rotate addresses inside their /64.
- The `HoneypotHit` alert now fires (it compared against the wrong name).

Trap ideas that targeted, link-following attackers find and people do not:
a `Disallow:` line in `robots.txt`, an HTML comment or a hidden link pointing
at a path that exists nowhere else (e.g. `/old-admin-backup/`), listed in
`paths`. Never use a path a real page links to visibly.

