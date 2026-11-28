# notifier.abuseipdb_report

Reports **high-confidence local bans** to [AbuseIPDB](https://www.abuseipdb.com/)
so other operators can block the same sources. It is a notifier: it receives
`IpBanned` alerts from the daemon's alert dispatcher.

**Dry run by default.** Until you set `dry_run: false`, nothing leaves the
host: every report that *would* be sent is appended to
`<data_dir>/plugins/notifier.abuseipdb_report/reports.jsonl`. Run it in dry
run for a few days, read that file, then decide.

## What is reported

A ban is reported only if **all** of these hold:

1. It is a local detector ban of a single address (`/32` or `/128`). Subnet
   bans, bans replicated from cluster peers, admin bans and CTI-triggered bans
   (someone else's verdict) are never reported.
2. The address is publicly routable (not private, loopback, link-local, CGN
   `100.64/10`, documentation, ULA, …).
3. One of the signals the ban was built from matches a **rule**. The built-in
   rules:

   | detector | signal reason contains | categories | comment label |
   |---|---|---|---|
   | `honeypot` | (any) | 21 | request to a decoy URL that is never linked |
   | `path_probe` | `query pattern`, `base64 payload`, `referer payload`, `path traversal`, `script in upload directory` | 21 (+16 for SQL patterns) | web application exploit payload |
   | `webshell_probe` | (any) | 21 | webshell probing |
   | `ssh_bruteforce` | `SSH user spray` | 18, 22 | SSH password spraying |
   | `ssh_bruteforce` | `SSH user enumeration` | 18, 22 | SSH user enumeration |

   Deliberately **not** reported: rate/volume detectors (`http_flood`,
   `http_4xx_flood`, `distributed_crawl`, `campaign`), soft reconnaissance,
   plain path probes (e.g. `/xmlrpc.php`, which WordPress.com's Jetpack calls),
   user-agent fingerprints (research scanners), spoofable port scans and
   single-source SSH failures (a user mistyping a password).
4. After `delay_secs` (default 1 h) the host ban is **still active** (a
   covering subnet ban does not count — unbanning the address cancels its
   report) and the address is **not whitelisted** — checked through the daemon's control socket. An
   operator who unbans a false positive within the delay keeps it from being
   published. If the ban state cannot be read, nothing is sent (retried with
   back-off, dropped after 4 attempts).
5. The address was not reported within `report_cooldown_secs` (7 days) and the
   daily cap `max_reports_per_day` (200) is not reached.

The report carries only: the address, the categories, the ban time and a
comment made of the matched rules' **labels** (`HiveGuard: SSH password
spraying`). Request paths, user names, user agents and detector reasons are
never sent.

## Configuration

```yaml
plugins:
  - id: notifier.abuseipdb_report
    config:
      dry_run: true                      # default; false = really report
      # api_key: "${file:/etc/hiveguard/abuseipdb-key}"   # required when dry_run is false
      # delay_secs: 3600
      # report_cooldown_secs: 604800
      # max_reports_per_day: 200
      # comment_prefix: "HiveGuard"
      # rules:                           # replaces the built-in rules
      #   - detector: honeypot
      #     categories: [21]
      #     label: "request to a decoy URL"
```

All keys: see `schema.json` (`additionalProperties: false` — an unknown key
stops the daemon at startup). The plugin needs a binary from release
`20261128` or later: older daemons do not attach the ban evidence to alerts, so
nothing would ever match.

The API key needs only the *report* permission. Keep it in a file readable by
the `hiveguard` user only (`chmod 0400`).

## Files (`<data_dir>/plugins/notifier.abuseipdb_report/`)

| file | content |
|---|---|
| `reports.jsonl` | one line per processed report: `ts`, `ip`, `banned_at`, `categories`, `comment`, `dry_run`, `outcome` (`dry_run`, `reported`, `skipped: ban no longer active`, `skipped: whitelisted`, `skipped: daily limit reached`, `rejected: HTTP 4xx …`, `dropped after N attempts: …`). Rotated to `reports.jsonl.1` past 10 MB. |
| `state.json` | pending queue, last report time per address (pruned after the cooldown), daily counter. Survives restarts. |

## Data protection

IP addresses are personal data under the GDPR. Sharing them with a
threat-intelligence service to protect networks is a legitimate interest
(recital 49) when limited to what is necessary — which is what the rules,
delay, re-check and minimal comment are for. Before enabling live mode:

- report only from hosts where you are the controller or have the site owners'
  agreement;
- mention the sharing in the sites' privacy notices;
- keep a short legitimate-interest assessment with your records of processing.
