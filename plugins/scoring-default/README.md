# scoring.default

Default weighted sliding-window accumulator scoring engine.

## Config example

```yaml
plugins:
  - id: scoring.default
    name: default-score
    config:
      accumulation_window_secs: 1800
      ban_severity_threshold: 100
      default_ban_duration_secs: 86400
```

## Repeat offenders and subnet escalation (on by default)

Two ban-policy layers sit on top of the accumulator. Both apply only to
decisions with at least one signal from a detector in `escalation_detectors`.

```yaml
      recidive_window_secs: 604800       # 0 = off
      recidive_multiplier: 4             # 1 = off
      recidive_max_ban_secs: 2592000     # 30 days
      subnet_escalation_v4_prefix: 24    # 0 = off; 16..31
      subnet_escalation_v6_prefix: 48    # 0 = off; 48..63, hosts counted per /64
      subnet_escalation_min_hosts: 4     # 0 = off
      subnet_escalation_window_secs: 3600
      subnet_escalation_ban_secs: 21600  # 6 h
      escalation_detectors: [path_probe, scanner_fingerprint, webshell_probe, campaign,
        http_login_bruteforce, http_auth_failure, ssh_bruteforce, smtp_bruteforce,
        port_scan, port_scan_slow, honeypot]   # the default list
      # subnet_escalation_exclude: [...]          # default: Cloudflare ranges (see below)
      extra_subnet_escalation_exclude: []         # appended to the list in effect
```

- **Repeat offenders.** A subject banned again within `recidive_window_secs`
  after its previous ban *ended* gets `max(detector duration, previous
  duration) × recidive_multiplier`, capped at `recidive_max_ban_secs` and
  never shorter than the detector's own duration: 24 h → 4 d → 16 d → 30 d.
  A short detector ban escalates from its own length (a 6 h `path_probe`
  query-pattern ban: 6 h → 24 h → 4 d → 16 d → 30 d); only a longer
  *previous* ban of the same subject raises the base (72 h then a 6 h
  offence → 12 d).
  Signals that arrive while the previous ban is still running (late log lines)
  are not a new offence. The ban reason says `repeat offence #N`.
- **Subnet escalation.** When `subnet_escalation_min_hosts` distinct hosts of
  one IPv4 /24 (IPv6 /48, counting /64s so rotation inside one subscriber's
  /64 is one host) are banned within `subnet_escalation_window_secs`, a
  follow-up decision bans the whole subnet for `subnet_escalation_ban_secs`
  with source `subnet_escalation`. The host bans are issued as well and
  outlive the subnet ban. The pipeline drops the subnet decision when it
  overlaps the whitelist (a whitelisted partner inside the /24 blocks it). A
  subnet that is escalated again after its ban ended gets the repeat-offence
  multiplier too (6 h → 24 h → 4 d …).
- **Excluded networks.** No subnet ban is issued for a subnet that overlaps
  `subnet_escalation_exclude` (host bans are unaffected, and the hosts do not
  count towards a subnet window). The default list is Cloudflare's published
  ranges — IPv4 `173.245.48.0/20 103.21.244.0/22 103.22.200.0/22
  103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20
  188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15
  104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22`, IPv6
  `2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
  2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32` — because requests from them
  are proxied traffic (a site behind Cloudflare without `real_ip`), Workers or
  WARP egress: one /24 carries many unrelated clients. A production replay
  (2026-10-22) escalated six Cloudflare /24s. Setting
  `subnet_escalation_exclude` **replaces** the list; add other CDN / proxy
  ranges with `extra_subnet_escalation_exclude`. Entries are CIDRs or bare
  addresses; an invalid entry fails startup.
- **Why an allow-list of detectors.** `http_4xx_flood`, `http_flood`,
  `bot_policy`, `timing`, `entropy`, `distributed_crawl` and CTI providers
  (`abuseipdb`, …) hit crawlers, shared NAT and mobile CGNAT pools, where
  several customers of one /24 can trip a volume threshold on the same day.
  Those bans neither count as offences nor towards a subnet. Detectors in the
  default list react to clearly hostile behaviour (secret-file probes,
  webshells, scanners, login/SSH/SMTP brute force, port scans, honeypots).
  Note that `path_probe` bans on a single probe: on a site whose users sit
  behind one large CGNAT /24, consider raising `subnet_escalation_min_hosts`
  or whitelisting the operator's range.
- **State.** The history lives only in process memory (not in the ban store,
  WAL or snapshot, whose format is unchanged): after a restart the next
  offence counts as a first one and subnet windows start empty. Memory is
  about 100 bytes per banned subject for `recidive_window_secs` after its ban
  ends (capped at 200 000 subjects) plus at most `min_hosts × 4 + 16` entries
  per active subnet window; maps are swept every 1024 decisions.
- Follow-ups produced by a CTI-only decision (only if a CTI provider is added
  to `escalation_detectors`) are issued with the next detector signal.
