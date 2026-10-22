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
```

- **Repeat offenders.** A subject banned again within `recidive_window_secs`
  after its previous ban *ended* gets `max(detector duration, previous
  duration) × recidive_multiplier`, capped at `recidive_max_ban_secs` and
  never shorter than the detector's own duration: 24 h → 4 d → 16 d → 30 d.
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
