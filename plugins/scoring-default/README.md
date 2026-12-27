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

## Severity per detector

A signal is worth `severity x confidence` points. The payload and anomaly
detectors do not carry a severity of their own: they report how complete a hit
is (`100` full, `20` partial, more for a growing series) and this engine
decides what that is worth. Defaults:

| `detector_severities` | `severity` (full hit) | `partial_severity` | points at confidence 0.9 |
|---|---|---|---|
| `sqli` | 180 | 40 (weak rule) | 162 / 36 |
| `traversal_lfi` | 150 | 40 (weak rule) | 135 / 36 |
| `xss` | 120 | 40 (weak rule) | 108 / 36 |
| `http_method_anomaly` | 120 (unknown method) | 60 (known, unusual) | 108 / 54 |
| `error_spike` | 100 (first series, +10 % per further error) | unused | 90, then more |
| `rest_enumeration` | 60 (each series) | unused | 54 |

```yaml
      detector_severities:              # unset fields keep the default
        sqli: { severity: 180, partial_severity: 40 }
        rest_enumeration: { severity: 60 }
      severity_multipliers:             # any detector, 0..10
        path_probe: 1.0
        error_spike: 0                  # reported, never contributes to a ban
```

All other detectors set their severity themselves; `severity_multipliers`
scales it. Names are those of ban sources (`sqli`, not `detector.sqli`). The
result is capped at 255. `/api/threats`, the journal and SIEM exports show the
value sent by the detector (100 / 20 for the six above), ban evidence the
severity booked here. A signal of severity 0 is report-only and stays 0.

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
        honeypot, sqli, traversal_lfi, xss]   # the default list
      # subnet_escalation_exclude: [...]          # default: Cloudflare ranges (see below)
      extra_subnet_escalation_exclude: []         # appended to the list in effect
      subnet_escalation_overrides: {}             # per-detector window/ban/min_hosts (see below)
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
- **Detector subnet signals in excluded networks.** The same list also
  applies to detectors that ask for a subnet ban themselves (the subnet tiers
  of `http_auth_failure` and `http_login_bruteforce`, `http_flood`,
  `port_scan`'s subnet tier): a signal wider than one host (IPv4 below /32,
  IPv6 below /64) that overlaps `subnet_escalation_exclude` is dropped on
  `record` instead of banning the anycast range. Host-scoped signals (/32,
  IPv6 /64) are unaffected; `subnet_escalation_exclude: []` turns this off
  together with the escalation exclusion. (Before 2026-11 such signals
  banned the Cloudflare subnet.) Whitelist overlap is checked earlier, in the
  pipeline, for every signal.
- **Per-detector overrides.** `subnet_escalation_overrides` adds one rule per
  detector next to the default rule:

  ```yaml
      subnet_escalation_overrides:
        http_auth_failure: { window_secs: 86400, ban_secs: 86400 }   # min_hosts inherits 4
  ```

  An override rule counts only that detector's host bans within its own
  window; the default rule keeps counting every escalation detector's bans
  within `subnet_escalation_window_secs` exactly as before. When several
  rules fire for one subnet the longest `ban_secs` wins; the reason names the
  rule's window. Unset fields inherit `subnet_escalation_*`; the detector must
  be in `escalation_detectors` (otherwise startup fails, since its bans would
  never count); `min_hosts` ≥ 1; `subnet_escalation_min_hosts: 0` disables
  overrides as well. Why per detector: Basic-Auth stuffing (2026-11) sent the
  next address of a /24 about every 2 h, so a 1 h window never saw 4 hosts;
  a production replay showed a 24 h window cutting the attempts by ~54 %.
  A 24 h window for *every* detector, though, would escalate mobile CGNAT and
  campus /24s where unrelated users collect a `path_probe` or `port_scan` ban
  each over a day. Memory: a hit is kept for the longest window that applies
  to it, at most `max(min_hosts) × 4 + 16` per subnet.
- **Why an allow-list of detectors.** `http_4xx_flood`, `http_flood`,
  `bot_policy`, `timing`, `entropy`, `distributed_crawl` and CTI providers
  (`abuseipdb`, …) hit crawlers, shared NAT and mobile CGNAT pools, where
  several customers of one /24 can trip a volume threshold on the same day.
  Those bans neither count as offences nor towards a subnet. Detectors in the
  default list react to clearly hostile behaviour (secret-file probes,
  webshells, scanners, login/SSH/SMTP brute force, honeypots). `port_scan`
  and `port_scan_slow` were removed from the default list (audit 2026-11-20,
  A-02): their evidence is spoofable, see the next section.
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

## Unverified-source evidence (on by default)

`port_scan` counts `[UFW BLOCK]` lines from `source.firewall`. ufw logs a
packet that never completed a handshake (a bare SYN, a UDP datagram), so
anyone on a network without egress filtering (BCP 38) can forge `SRC=`: six
spoofed SYNs to six closed ports banned the victim for 48 h, four victims of
one /24 escalated to a /24 ban, and the ban replicated to the cluster. Bans of
a DNS resolver, a payment gateway or a cluster peer also cut the connections
the server opens itself (the `input` drop rule drops their replies).

```yaml
      unverified_source_detectors: [port_scan, port_scan_slow]   # the default
      unverified_source_max_ban_secs: 86400                      # 0 = no ceiling
```

Signals of these detectors still count towards `ban_severity_threshold`.
When the verified signals of the bucket reach the threshold on their own, the
decision is built from them alone (duration, subject, source) and the
unverified ones only add severity. Otherwise the ban is **unverified**:

- its duration is capped at `unverified_source_max_ban_secs` (24 h; 1 h before release 20261218 —
  scanners came back every 1–3 h and collected ~12 one-hour bans a day);
- it never counts as a repeat offence and never counts towards subnet
  escalation, even if the detector is listed in `escalation_detectors`;
- its source is the unverified detector (`LocalDetector("port_scan")`), so
  the cluster does not announce it (`trust.local_only_detectors`, same default
  list); the reason ends with `unverified source (port_scan: address may be
  spoofed)`.

`unverified_source_detectors: []` restores the behaviour of older builds (add
`port_scan`/`port_scan_slow` back to `escalation_detectors` too, if wanted).
Cluster peers, seeds and the host's DNS resolvers are additionally protected
from every detector by the daemon (`node.protect_infrastructure`, see the main
README).

Rollout: builds older than this key reject `unverified_source_detectors` and
`unverified_source_max_ban_secs` (`additionalProperties: false`): deploy the
binary before setting them. Leaving them out keeps the defaults above.

## Memory bound of signal buckets

Signals below the ban threshold wait in a per-subject bucket for
`accumulation_window_secs`. A ban empties only its own bucket, so before
2026-11 the buckets of sources that never reached the threshold (rotating
addresses, background noise) stayed in memory for good. Every 1024
evaluations the engine now drops signals older than the window and empty
buckets; above 200000 buckets it keeps the 150000 with the highest
accumulated score (closest to a ban). No configuration key.
