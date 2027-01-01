# HiveGuard Operations Manual

## Table of Contents

1. [Status and Caveats](#1-status-and-caveats)
2. [Prerequisites](#2-prerequisites)
3. [Building from Source](#3-building-from-source)
4. [Installation](#4-installation)
5. [Configuration Reference](#5-configuration-reference)
6. [Deployment Scenarios](#6-deployment-scenarios)
7. [CLI Usage](#7-cli-usage)
8. [REST API](#8-rest-api)
9. [Monitoring & Observability](#9-monitoring--observability)
10. [Cluster Mode](#10-cluster-mode)
11. [Security Hardening](#11-security-hardening)
12. [Backup & Recovery](#12-backup--recovery)
13. [Troubleshooting](#13-troubleshooting)
14. [Upgrading](#14-upgrading)
15. [Known Limitations](#15-known-limitations)

---

## 1. Status and Caveats

HiveGuard runs in production on a small number of servers, alone and as a
two-node cluster. It is still version 0.1.0: configuration and API may change
between releases, so pin a commit and read the notes in the
[README](../README.md) before upgrading.

| Area | What to know |
|------|--------------|
| **False positives** | Start with `enforcer.observe`, which logs what would be banned and touches nothing. Move to `enforcer.nftables` after you have read a week or two of its decisions. |
| **Locking yourself out** | Put your own addresses in `whitelist:` before you enable a blocking enforcer. |
| **Cluster** | Used in production with two nodes. Larger clusters are covered by tests only. |
| **REST API** | Plain HTTP. Keep it on `127.0.0.1` or behind a TLS reverse proxy. |
| **Firewall** | Rules are applied through the `nft` command, not native netlink, in a table of their own (`inet hiveguard`). They filter the `input` path, so ports published by Docker are not covered. |
| **State** | Snapshots and a write-ahead log with checksums; bans survive restarts and a torn WAL tail. Older binaries cannot read newer state (section 14). |

---

## 2. Prerequisites

### System Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| OS | Linux (Debian/Ubuntu 22+, RHEL 9+) | Debian 12 / Ubuntu 24.04 |
| Kernel | 5.10+ | 6.1+ |
| Architecture | x86_64 | x86_64 |
| RAM for the daemon | 64 MB | 512 MB; it grows with the number of attacking addresses |
| Disk | 100 MB (binary + data) | 1 GB |
| CPU | 1 core | 2+ cores |

### Build Dependencies

```bash
# Debian/Ubuntu
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libssl-dev

# RHEL/Fedora
sudo dnf install -y gcc gcc-c++ make cmake openssl-devel pkg-config
```

### Rust Toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
# rust-toolchain.toml pins the version (1.91.1); rustup installs it on the first build
```

### Runtime Dependencies

```bash
# For nftables enforcement backend
sudo apt-get install -y nftables      # Debian/Ubuntu
sudo dnf install -y nftables          # RHEL

# For ipset enforcement backend (alternative)
sudo apt-get install -y ipset         # Debian/Ubuntu
```

---

## 3. Building from Source

### Standard Build

```bash
git clone <repository-url> HiveGuard
cd HiveGuard

# Release build (optimized)
cargo build --release -p hiveguard-daemon

# Binary location
ls -la target/release/hiveguard-daemon
```

The default build (`distribution-standard`) contains the file, firewall, syslog
and journald sources, all detectors except Sigma, the nftables and observe
enforcers, GeoIP, the webhook and AbuseIPDB-report notifiers, clustering and the
UI plugins. Message queues, cloud sources, ipset, Cloudflare, the other
threat-intelligence providers, Sigma and the SIEM sinks need:

```bash
cargo build --release -p hiveguard-daemon --features distribution-enterprise
```

A plugin that is configured but not compiled in stops the daemon at startup.

### Run Tests (recommended before deploying)

```bash
# All tests (excludes nftables integration tests that need root)
cargo test --workspace

# Include nftables integration tests (requires root)
sudo cargo test --workspace -- --include-ignored
```

### Docker Build

```bash
docker build -t hiveguard .
```

The image is Debian slim with nftables and ca-certificates.

---

## 4. Installation

### Automated Install (recommended)

The install script creates the system user, directories, config, and systemd unit:

```bash
# Build first
cargo build --release -p hiveguard-daemon

# Run installer as root
sudo ./scripts/install.sh ./target/release/hiveguard-daemon
```

This performs:
1. Creates `hiveguard` system user (no login shell)
2. Installs binary to `/usr/local/bin/hiveguard`
3. Creates `/etc/hiveguard/` and copies `config.example.yaml` to `config.yaml`
4. Creates `/var/lib/hiveguard/` (data directory, owned by `hiveguard`)
5. Installs systemd unit to `/etc/systemd/system/hiveguard.service`
6. Enables the service (does **not** start it)

Then create the API token that the example config refers to, and edit the config:

```bash
openssl rand -hex 32 | sudo install -m 0640 -o root -g hiveguard /dev/stdin /etc/hiveguard/ui-token
sudo nano /etc/hiveguard/config.yaml
```

### Manual Install

```bash
# 1. Create system user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin hiveguard

# 2. Install binary
sudo install -m 0755 target/release/hiveguard-daemon /usr/local/bin/hiveguard

# 3. Create config directory
sudo mkdir -p /etc/hiveguard
sudo cp config.example.yaml /etc/hiveguard/config.yaml
sudo chown root:hiveguard /etc/hiveguard/config.yaml
sudo chmod 0640 /etc/hiveguard/config.yaml

# 4. Create data directory
sudo mkdir -p /var/lib/hiveguard
sudo chown hiveguard:hiveguard /var/lib/hiveguard
sudo chmod 0750 /var/lib/hiveguard

# 5. Create the API token
openssl rand -hex 32 | sudo install -m 0640 -o root -g hiveguard /dev/stdin /etc/hiveguard/ui-token

# 6. Install systemd service
sudo cp hiveguard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable hiveguard
```

### Docker Install

```bash
docker run -d \
  --name hiveguard \
  --restart unless-stopped \
  --network host \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --cap-add DAC_READ_SEARCH \
  -v /etc/hiveguard:/etc/hiveguard:ro \
  -v /var/lib/hiveguard:/var/lib/hiveguard \
  -v /var/log:/var/log:ro \
  hiveguard
```

- `--network host` is required: otherwise bans land in the container's own
  network namespace and protect nothing.
- `NET_ADMIN` manages the firewall, `DAC_READ_SEARCH` reads log files of other
  users.
- The image has no `journalctl`. Use `source.file.ssh` instead of
  `source.journald`; the config copied into the image uses journald, so mount
  your own.
- With `--cap-drop ALL` the mounted data directory has to belong to root.

---

## 5. Configuration Reference

The daemon reads one YAML file, `/etc/hiveguard/config.yaml`. Everything that
does work is a plugin under `plugins:`. Two are mandatory, a scoring engine and
an enforcer; without sources and detectors nothing is found. This chapter shows
the common parts; [`config.example.yaml`](../config.example.yaml) has every
option, and each plugin has a `README.md` and `schema.json` under `plugins/`.

> **Legacy sections.** Top-level `sources:`, `detectors:`, `scoring:` and
> `enforcement:` come from before the plugin system. They are parsed but have no
> effect. Convert an old file with
> `cargo run -p hiveguard-migrate-config -- -i old.yaml -o new.yaml`.

### Minimal Configuration

Reads SSH logins, decides, and only logs the decision:

```yaml
node:
  name: "my-server-01"
  listen_gossip: ""                  # single server: no cluster port

plugins:
  - id: scoring.default
  - id: enforcer.observe             # start here
  - id: source.journald
    config:
      units: ["ssh.service"]         # sshd.service on RHEL-like systems
  - id: detector.ssh_bruteforce
```

### A Web Server

```yaml
node:
  name: "web-prod-01"                # required
  listen_gossip: ""                  # "0.0.0.0:7946" in a cluster, see section 10
  data_dir: "/var/lib/hiveguard"     # snapshots, WAL, offsets, identity keys

# Never banned. Always include your own addresses!
whitelist:
  - "127.0.0.0/8"
  - "::1/128"
  - "10.0.0.0/8"
  # - "203.0.113.50/32"              # your SSH jump host

persistence:
  snapshot_interval: "5m"
  wal_sync_mode: "fdatasync"         # fdatasync | sync | none
  max_wal_size_mb: 100

plugins:
  # --- Decision -----------------------------------------------------------
  - id: scoring.default
    config:
      accumulation_window_secs: 1800 # signals of one address add up this long
      ban_severity_threshold: 100    # severity x confidence needed for a ban
      default_ban_duration_secs: 86400

  # --- Firewall -----------------------------------------------------------
  - id: enforcer.nftables            # or enforcer.observe
    config:
      table: hiveguard
      set_name: hiveguard_blocklist

  # --- Logs ---------------------------------------------------------------
  - id: source.journald
    config:
      units: ["ssh.service"]
  - id: source.file.nginx
    config:
      path: "/var/log/nginx/access.log"
  - id: source.file.postfix
    config:
      path: "/var/log/mail.log"
  - id: source.firewall              # UFW log, feeds detector.port_scan
    config:
      path: "/var/log/ufw.log"
  - id: source.file.custom
    config:
      path: "/var/log/myapp/security.log"
      pattern: 'FAILED_LOGIN ip=(?P<ip>\S+) user=(?P<user>\S+)'
      detector: "myapp_login"        # label used in bans and metrics

  # --- Detectors (values shown are the defaults) --------------------------
  - id: detector.ssh_bruteforce
    config:
      threshold: 5                   # failed logins
      window_secs: 300
      ban_duration_secs: 86400
      enum_threshold: 3              # unknown user names
      enum_window_secs: 120
      enum_ban_duration_secs: 172800
  - id: detector.path_probe          # /.env, /phpmyadmin, ...
    config:
      extra_paths: ["/old-admin"]    # added to the built-in list
  - id: detector.scanner_fingerprint # sqlmap, nikto, nuclei, ...
  - id: detector.sqli
  - id: detector.traversal_lfi
  - id: detector.http_4xx_flood
    config:
      threshold: 50
      window_secs: 60
      ban_duration_secs: 3600
  - id: detector.http_flood
  - id: detector.smtp_bruteforce
  - id: detector.port_scan
  - id: detector.honeypot
    config:
      paths: ["/backup.sql", "/db-dump.sql"]   # nobody has a reason to ask

  # --- REST API, web panel, /metrics --------------------------------------
  - id: ui.rest
    config:
      bind_addr: "127.0.0.1:8443"
      auth_token: "${file:/etc/hiveguard/ui-token}"

# What the Agent API (docs/AGENT_API.md) may read besides the logs above
agent:
  read_token_file: /etc/hiveguard/agent-token   # optional read-only token
  log_sources:
    - name: nginx_error
      path: /var/log/nginx/error.log
      format: raw                    # nginx | ssh | postfix | ufw | syslog | raw
  journal_units: [hiveguard]
```

Notes:

- **WordPress sites:** the built-in `path_probe` list contains `/wp-login.php`
  and `/wp-admin`, so the first visit to the login page is a ban. Replace the
  list with your own `paths:` there, or whitelist the editors.
- An explicit `paths:` or `scanners:` **replaces** the built-in list and misses
  later additions. Use `extra_paths:` and `extra_scanners:` to add to it.
- Unknown keys inside a plugin's `config:` stop the daemon at startup. Unknown
  top-level keys are ignored without a word, so watch for typing errors.
- File sources start at the end of the log the first time and remember their
  position. A missing log file is logged as an error and tried again.
- Secrets: `${file:/path}` inserts the content of a file, `${env:NAME}` a
  variable of the service.

### Checking a Configuration

A running daemon checks a new file without applying it:

```bash
python3 -c 'import json,sys; print(json.dumps({"content": open(sys.argv[1]).read()}))' new.yaml |
  curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d @- http://127.0.0.1:8443/api/agent/config/validate
```

Changes take effect after `sudo systemctl restart hiveguard`.

### Duration Format

Core sections (`persistence`, `trust`) and the CLI accept strings. Plugin options
ending in `_secs` take a number of seconds.
- `"30s"` — 30 seconds
- `"5m"` — 5 minutes
- `"24h"` — 24 hours
- `"7d"` — 7 days
- `"permanent"` — never expires

---

## 6. Deployment Scenarios

### Scenario A: Evaluation (observe-only)

The recommended way to start. **No firewall changes are made.** Use the minimal
configuration from section 5, or the web server one with `- id: enforcer.observe`
(without a `config:` block) in place of `enforcer.nftables`.

```bash
sudo systemctl start hiveguard
sudo journalctl -u hiveguard -f
```

Watch the log for detection signals and would-be bans. Validate that:
- Whitelisted IPs are never flagged
- Detections match real attacks (check against your access logs)
- No false positives on legitimate traffic

### Scenario B: Single Server with nftables

After validating in observe-only mode, add your management address to
`whitelist:` and change the enforcer:

```yaml
plugins:
  - id: enforcer.nftables
    config:
      table: hiveguard
      set_name: hiveguard_blocklist
```

> **WARNING:** Before enabling `enforcer.nftables`, **always** whitelist your management IP addresses. Locking yourself out requires console/IPMI access to recover.

```bash
sudo systemctl restart hiveguard

# Verify nftables rules were created
sudo nft list table inet hiveguard
```

Bans recorded while observing are kept. Review them with `hiveguard list-bans`
before the switch: they are applied to the firewall at the next start.

### Scenario C: Multi-node Cluster

See [section 10](#10-cluster-mode).

### Scenario D: Docker Compose (multi-service)

```yaml
services:
  hiveguard:
    build: .
    cap_drop: [ALL]
    cap_add:
      - NET_ADMIN
      - DAC_READ_SEARCH
    volumes:
      - /etc/hiveguard:/etc/hiveguard:ro
      - hiveguard-data:/var/lib/hiveguard
      - /var/log:/var/log:ro
    network_mode: host            # the host's firewall, not the container's
    restart: unless-stopped

volumes:
  hiveguard-data:
```

> Note: `network_mode: host` is required for nftables/ipset to affect the host's firewall.

---

## 7. CLI Usage

The HiveGuard binary serves as both the daemon and the CLI client. CLI commands communicate with the running daemon via a Unix socket at `/var/run/hiveguard/hiveguard.sock`.

### Start the Daemon

```bash
# Foreground (for debugging)
hiveguard -c /etc/hiveguard/config.yaml run

# Via systemd (production)
sudo systemctl start hiveguard
```

### Status

```bash
hiveguard -c /etc/hiveguard/config.yaml status
```
Output:
```
HiveGuard v0.1.0
Uptime: 2d 5h 32m 10s
Active bans: 47
Whitelisted: 5
```

### Ban Management

```bash
# Ban an IP for 24 hours
hiveguard -c /etc/hiveguard/config.yaml ban 203.0.113.42 -t 24h -r "manual: port scanning"

# Ban a CIDR permanently
hiveguard -c /etc/hiveguard/config.yaml ban 198.51.100.0/24 -t permanent -r "known botnet"

# Remove a ban
hiveguard -c /etc/hiveguard/config.yaml unban 203.0.113.42

# List active bans (with optional limit)
hiveguard -c /etc/hiveguard/config.yaml list-bans --limit 50

# Show top threats by severity
hiveguard -c /etc/hiveguard/config.yaml top --threats 10

# Export bans
hiveguard -c /etc/hiveguard/config.yaml export --format json
hiveguard -c /etc/hiveguard/config.yaml export --format csv
```

### Whitelist Management

```bash
hiveguard -c /etc/hiveguard/config.yaml whitelist add 10.0.0.0/8
hiveguard -c /etc/hiveguard/config.yaml whitelist remove 10.0.0.0/8
hiveguard -c /etc/hiveguard/config.yaml whitelist list
```

### Socket Path Override

```bash
hiveguard -s /custom/path/hiveguard.sock status
```

Bans and whitelist entries made here survive restarts, but they are not written
to `config.yaml`. Removing a ban or adding a whitelist entry is local: repeat it
on every node of a cluster.

---

## 8. REST API

The REST API is served by the `ui.rest` plugin. Enable it in config:
```yaml
plugins:
  - id: ui.rest
    config:
      bind_addr: "127.0.0.1:8443"
      auth_token: "${file:/etc/hiveguard/ui-token}"
```

### Authentication

Everything except `/metrics` and `/api/health` requires a Bearer token:
```
Authorization: Bearer TOKEN
```

An optional second token (`agent.read_token_file`) is read-only: it cannot ban,
unban or change anything. Give that one to dashboards and AI agents.

### Endpoints

The common ones. The full contract is
[`plugins/ui-rest/openapi.yaml`](../plugins/ui-rest/openapi.yaml).

#### GET /api/stats
```bash
curl -H "Authorization: Bearer TOKEN" http://127.0.0.1:8443/api/stats
```
```json
{"uptime_secs": 86400, "total_bans": 47, "total_whitelisted": 5, "version": "0.1.0"}
```

#### GET /api/bans?limit=N&offset=M
```bash
curl -H "Authorization: Bearer TOKEN" "http://127.0.0.1:8443/api/bans?limit=10&offset=0"
```

#### POST /api/bans
```bash
curl -X POST -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"subject":"192.0.2.10/32","reason":"manual ban","duration":{"secs":86400,"nanos":0}}' \
  http://127.0.0.1:8443/api/bans
```

#### DELETE /api/bans/{cidr}
```bash
curl -X DELETE -H "Authorization: Bearer TOKEN" \
  http://127.0.0.1:8443/api/bans/192.0.2.10
```

#### GET /api/whitelist
```bash
curl -H "Authorization: Bearer TOKEN" http://127.0.0.1:8443/api/whitelist
```

#### GET /api/peers
```bash
curl -H "Authorization: Bearer TOKEN" http://127.0.0.1:8443/api/peers
```

#### GET /metrics (no auth required)
```bash
curl http://127.0.0.1:8443/metrics
```

### Agent API (`/api/agent/*`)

The same plugin also serves a read-mostly analysis API for AI agents
and analysts: `overview`, filtered `bans` / `threats`, `logs/sources`,
`logs/query`, `logs/stats`, `ip` (cross-source IP profile), `journal`,
`detectors`, `catalog`, `config/validate` (dry run) and the SSE stream
`/api/agent/stream`. Full contract: [`AGENT_API.md`](AGENT_API.md).
An MCP server exposing these endpoints as tools lives in `tools/mcp/`.

```bash
curl -H "Authorization: Bearer TOKEN" http://127.0.0.1:8443/api/agent/overview
curl -X POST -H "Authorization: Bearer TOKEN" -H "Content-Type: application/json" \
  -d '{"source":"nginx","since":"24h","group_by":"ip","top":10}' \
  http://127.0.0.1:8443/api/agent/logs/stats
```

`GET /api/agent/logs/sources` lists the source names.

### Limits

The API has no general rate limit; put one in the reverse proxy if you expose it.
The Agent API runs at most two log scans at a time and answers `429` with
`Retry-After: 5` to more. Log push (`POST /api/ingest/logs`) is limited by
`ingest.rate_limit_per_sec`.

---

## 9. Monitoring & Observability

### Prometheus Metrics

The `/metrics` endpoint (no authentication) exposes:

| Metric | Type | Description |
|--------|------|-------------|
| `hiveguard_active_bans` | Gauge | Current active ban count |
| `hiveguard_whitelisted_count` | Gauge | Whitelist entry count |
| `hiveguard_peer_count` | Gauge | Cluster peer count |
| `hiveguard_memory_usage_bytes` | Gauge | Process RSS memory (from /proc) |
| `hiveguard_events_processed_total{source}` | Counter | Events processed, labeled by source (`journald`, `nginx`, `firewall`, ...) |
| `hiveguard_bans_created_total{detector}` | Counter | Bans created, labeled by detector |
| `hiveguard_bans_expired_total` | Counter | Expired bans auto-removed |
| `hiveguard_detection_signals_total{detector}` | Counter | Detection signals, labeled by detector |
| `hiveguard_event_processing_duration_seconds{source}` | Histogram | Per-event processing latency |
| `hiveguard_enforcement_duration_seconds{operation}` | Histogram | Enforcement operation timing (apply/remove) |
| `hiveguard_under_attack{detector}` | Gauge | 1 while a distributed attack is under way |
| `hiveguard_gate_requests_total{stage,verdict}` | Counter | Requests judged by the [request gate](REQUEST_GATE.md) |
| `hiveguard_gate_duration_seconds{operation}` | Histogram | Time the gate takes per request |

### Prometheus Scrape Config

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'hiveguard'
    static_configs:
      - targets: ['localhost:8443']
    scrape_interval: 15s
```

### Grafana Dashboard Queries (examples)

```promql
# Ban rate over time
rate(hiveguard_bans_created_total[5m])

# Events per second by source
rate(hiveguard_events_processed_total[1m])

# P95 event processing latency
histogram_quantile(0.95, rate(hiveguard_event_processing_duration_seconds_bucket[5m]))

# Active bans
hiveguard_active_bans
```

### systemd Journal Logs

```bash
# Follow live logs
sudo journalctl -u hiveguard -f

# Last 100 lines
sudo journalctl -u hiveguard -n 100

# Since boot
sudo journalctl -u hiveguard -b

# Filter by severity
sudo journalctl -u hiveguard -p warning
```

### Log Levels

HiveGuard uses `tracing` with standard levels:
- `ERROR` — failures requiring attention (WAL write errors, config issues)
- `WARN` — non-critical issues (malformed log lines, rate limit exceeded)
- `INFO` — operational events (bans created/removed, sources started, snapshots)
- `DEBUG` — per-event processing details
- `TRACE` — very verbose parser output

Set the log level via the `RUST_LOG` environment variable:
```bash
# In systemd override
sudo systemctl edit hiveguard
# Add:
# [Service]
# Environment="RUST_LOG=hiveguard=info"
```

---

## 10. Cluster Mode

### How It Works

1. **Identity:** Each node generates an Ed25519 keypair on first start. Keys are stored in `data_dir/identity/`.
2. **Transport:** Nodes communicate via QUIC/TLS 1.3 (mutual TLS with self-signed certificates).
3. **Membership:** SWIM protocol detects node failures (probe → suspect → dead).
4. **Gossip:** Ban records propagate as CRDTs (Conflict-free Replicated Data Types). Merges are commutative, associative, and idempotent.
5. **Trust:** Each node maintains per-peer trust scores. Bans from untrusted peers require corroboration from multiple reporters.
6. **Anti-poisoning:** Rate limiting (100 bans/min per peer), quarantine (10x median detection), and grace periods for new nodes.

### Cluster Setup

Each node logs its fingerprint at startup (`node identity fingerprint=...`).
Start every node once, collect the fingerprints, then list the other nodes:

```yaml
node:
  name: "node-a"
  listen_gossip: "0.0.0.0:7946"
  cluster_mode: strict               # accept only the fingerprints below
  seeds:
    - address: "10.0.1.2:7946"
      fingerprint: "FINGERPRINT_OF_NODE_B"
  founder_nodes:                     # fully trusted from the start
    - "FINGERPRINT_OF_NODE_B"

trust:
  ban_threshold: 1.0                 # one trusted node is enough
```

- In `strict` mode a seed without a fingerprint is not accepted.
  `cluster_mode: auto-accept` takes plain addresses and trusts whoever answers;
  use it for development only.
- The default `ban_threshold: 2.0` wants two independent reporters. In a cluster
  of two that is never reached, and no ban is taken over.
- An empty `listen_gossip` runs the node alone. Left out, it defaults to
  `0.0.0.0:7946`.

### What Is Not Replicated

- Permanent bans, bans longer than 24 h and ranges wider than /24 (IPv4) or /48
  (IPv6), by default (`trust.remote_*`)
- Bans from `port_scan`, whose evidence can be forged
  (`trust.local_only_detectors`)
- Unbans and whitelist entries

### Firewall Rules for Cluster

Gossip is QUIC, so UDP only. Open the port between the nodes and to nobody else:

```bash
sudo ufw allow proto udp from 10.0.1.2 to any port 7946
```

---

## 11. Security Hardening

### systemd Hardening (enabled by default)

The provided `hiveguard.service` includes:

```ini
# Minimal capabilities
AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH
NoNewPrivileges=true

# Filesystem protection
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/hiveguard /run/hiveguard

# Kernel hardening
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

# Additional restrictions
RestrictSUIDSGID=true
MemoryDenyWriteExecute=true
LockPersonality=true
RestrictRealtime=true
RestrictNamespaces=true
```

### REST API Security

1. **Always set `auth_token`** to a strong random value:
   ```bash
   # Generate a secure token
   openssl rand -hex 32
   ```
2. **Bind to localhost** (`127.0.0.1`) unless accessed remotely
3. **Use a reverse proxy with TLS** (nginx/caddy) for remote API access — HiveGuard's REST API is plain HTTP
4. **Limit requests in the proxy**; the API itself does not

### Config File Permissions

```bash
sudo chown root:hiveguard /etc/hiveguard/config.yaml
sudo chmod 0640 /etc/hiveguard/config.yaml
```

### Whitelist Best Practices

> **CRITICAL:** Always whitelist your management IPs before enabling a blocking enforcer. Failure to do so can lock you out of the server.

```yaml
whitelist:
  - "127.0.0.0/8"
  - "::1/128"
  - "YOUR.SSH.JUMPHOST.IP/32"
  - "YOUR.OFFICE.CIDR/24"
  - "YOUR.MONITORING.IP/32"
```

---

## 12. Backup & Recovery

### What to Back Up

| Path | Contents | Priority |
|------|----------|----------|
| `/etc/hiveguard/config.yaml` | Configuration | Critical |
| `/var/lib/hiveguard/snapshot.bin` | Full state snapshot (bans, whitelist, CRDT bans) | High |
| `/var/lib/hiveguard/wal.bin` | Write-ahead log (changes since last snapshot) | High |
| `/var/lib/hiveguard/identity/` | Ed25519 keypair (node identity for cluster) | High (cluster mode) |
| `/var/lib/hiveguard/plugins/` | Plugin data, such as positions in log files | Low |

### Backup Script Example

```bash
#!/bin/bash
BACKUP_DIR="/backup/hiveguard/$(date +%Y%m%d)"
mkdir -p "$BACKUP_DIR"
cp /etc/hiveguard/config.yaml "$BACKUP_DIR/"
cp /var/lib/hiveguard/snapshot.bin "$BACKUP_DIR/" 2>/dev/null
cp /var/lib/hiveguard/wal.bin "$BACKUP_DIR/" 2>/dev/null
cp -r /var/lib/hiveguard/identity/ "$BACKUP_DIR/" 2>/dev/null
```

### Recovery Process

1. **Normal restart:** HiveGuard automatically recovers from snapshot + WAL replay.
2. **Corrupted WAL:** HiveGuard reads valid entries up to the first corruption point. Data loss is limited to entries after the last valid record.
3. **Corrupted snapshot:** Delete the snapshot file; HiveGuard will start fresh. If WAL is intact, it replays from the beginning.
4. **Full data loss:** Copy `snapshot.bin` from backup to `/var/lib/hiveguard/`, restart the service.

### Snapshot Behavior

- Snapshots are taken every `snapshot_interval` (default: 5 minutes)
- Snapshots use atomic writes (write to temp file, then rename) — no partial/corrupt snapshots
- After each snapshot, the WAL is truncated
- A final snapshot is taken on graceful shutdown
- Format: V4 (`HVGD0004`); V1 to V3 are read as well

---

## 13. Troubleshooting

### Service Won't Start

```bash
# Check service status
sudo systemctl status hiveguard

# Check logs for errors
sudo journalctl -u hiveguard -e --no-pager

# Common issues:
# - "no enforcer plugin configured": a config from before the plugin system (section 5)
# - "config violates schema": a wrong key in a plugin's config, named in the message
# - "secret resolution failed": a missing ${file:...} or ${env:...}
# - Config file missing or invalid YAML
# - Data directory permissions (must be owned by hiveguard user)
# - Socket file from previous crash (rm /var/run/hiveguard/hiveguard.sock)
```

### "Permission denied" on Log Files

The service gets `CAP_DAC_READ_SEARCH` from systemd to read log files. Verify:
```bash
systemctl show hiveguard -p AmbientCapabilities
```

Alternatively, add the `hiveguard` user to the relevant log group:
```bash
sudo usermod -aG adm hiveguard          # Debian/Ubuntu (auth.log, syslog)
sudo usermod -aG www-data hiveguard     # Nginx logs
sudo usermod -aG systemd-journal hiveguard   # journald
```

### No Detections Firing

1. Check the startup line `plugins loaded sources=... detectors=...`; zero means they are missing under `plugins:`
2. Verify log files exist and are being written to
3. Check that `hiveguard_events_processed_total` grows for each source
4. Review thresholds — they may be too high for your traffic
5. Run in foreground with debug logging:
   ```bash
   RUST_LOG=hiveguard=debug hiveguard -c /etc/hiveguard/config.yaml run
   ```

### False Positives

1. **Lower priority:** Start with `enforcer.observe` to validate detections
2. **Whitelist known IPs:** Add monitoring systems, load balancers, CDN IPs
3. **Raise thresholds:** Increase `threshold` values for noisy detectors
4. **Disable detectors:** Remove the plugin entry, or set its factor to `0` in `severity_multipliers` of `scoring.default` to report only

### CLI Can't Connect to Daemon

```bash
# Check socket exists
ls -la /var/run/hiveguard/hiveguard.sock

# Check daemon is running
systemctl is-active hiveguard

# Check socket permissions
# The socket should be accessible by the user running the CLI
```

### High Memory Usage

Memory follows the number of addresses seen recently, not the number of bans:
the detectors remember each one. A botnet of tens of thousands of addresses costs
a few hundred megabytes. Large log scans through the Agent API need more for a
moment and give it back afterwards.

- `systemctl status` includes the page cache. The process itself is `VmRSS` in
  `/proc/<pid>/status`, or `hiveguard_memory_usage_bytes`.
- The unit sets `MemoryHigh=768M` and `MemoryMax=1G`. Above `MemoryHigh` the
  kernel slows the daemon down, which can show up as `nft command timed out`.
  Raise it with `sudo systemctl edit hiveguard` on busy servers.
- `max_tracked_ips` and `max_keys` limit individual detectors.

### nftables Rules Not Working

```bash
# Check HiveGuard's table exists
sudo nft list table inet hiveguard

# Check sets have elements
sudo nft list set inet hiveguard hiveguard_blocklist
sudo nft list set inet hiveguard hiveguard_blocklist_v6

# Check chain priority (should be -10, before standard filter chains)
sudo nft list chain inet hiveguard input
```

---

## 14. Upgrading

For production servers use the guarded packages in
[`scripts/upgrade/`](../scripts/upgrade/README.md): they check the state first,
take a backup, watch the new version and roll back on their own. By hand:

### Procedure

1. **Build the new version:**
   ```bash
   git pull
   cargo build --release -p hiveguard-daemon
   cargo test --workspace
   ```

2. **Stop the service and back up its state:**
   ```bash
   sudo systemctl stop hiveguard
   sudo cp -a /var/lib/hiveguard /var/lib/hiveguard.bak
   sudo cp /usr/local/bin/hiveguard /usr/local/bin/hiveguard.bak
   ```
   HiveGuard takes a final snapshot on graceful shutdown.

3. **Replace the binary:**
   ```bash
   sudo install -m 0755 target/release/hiveguard-daemon /usr/local/bin/hiveguard
   ```

4. **Review config changes:**
   Compare your config against the latest `config.example.yaml` for new options.

5. **Start the service:**
   ```bash
   sudo systemctl start hiveguard
   sudo journalctl -u hiveguard -f   # Watch for startup success
   ```

### Data Compatibility

- New versions read all older snapshots (V1 to V4).
- **Going back needs the backup.** Older binaries cannot read V4 snapshots or
  newer WAL entries, so restore the data directory together with the binary.
- A new plugin key stops an older binary at startup: binary first, config second.

---

## 15. Known Limitations

| Limitation | Impact | Workaround |
|------------|--------|------------|
| REST API is plain HTTP | No encryption for API traffic | Bind to localhost or use a TLS reverse proxy |
| Logs are read after the fact | The first request of an attack is answered | The [request gate](REQUEST_GATE.md) judges requests beforehand |
| Firewall rules cover `input` only | Ports published by Docker are not protected | Let a proxy on the host accept the traffic |
| nftables through the `nft` command | Slower than netlink | Sufficient for ordinary ban rates |
| Unbans are local | A cluster keeps the ban on other nodes | Repeat the unban on each node |
| Slack, Teams, Discord, Telegram, PagerDuty and e-mail notifiers | Crates exist, but no build of the daemon links them | `notifier.webhook` |
| No automatic key rotation | Ed25519 keys are generated once | Delete the identity directory, restart, and update the fingerprint on the peers |
| `replay` command | A stub | None |
| Custom parsers limited to regex | Complex formats need code | Named groups `(?P<ip>...)` |

---

## Appendix A: File Layout

```
/usr/local/bin/hiveguard                    # Daemon binary
/etc/hiveguard/config.yaml                  # Configuration
/etc/hiveguard/ui-token                     # API token
/etc/systemd/system/hiveguard.service       # systemd unit file
/var/lib/hiveguard/                         # Data directory
├── snapshot.bin                            # Full state snapshot (V4)
├── wal.bin                                 # Write-ahead log
├── identity/                               # Node identity (cluster)
│   ├── node.key                            # Ed25519 private key (PKCS#8 DER)
│   └── node.crt                            # Self-signed X.509 certificate (DER)
└── plugins/<plugin id>/                    # Plugin data, e.g. log file offsets
/var/run/hiveguard/hiveguard.sock           # Unix domain socket (CLI ↔ daemon)
```

## Appendix B: Detector Summary

Defaults of the most used detectors. All of them are listed in the
[README](../README.md#plugin-catalog), with options in `plugins/detector-*/README.md`.

| Detector | Trigger | Ban | Severity |
|----------|---------|-----|----------|
| `ssh_bruteforce` | 5 failed logins in 5 min, or 8 in 24 h | 24 h / 48 h | 150 |
| `ssh_bruteforce` (user names) | 3 unknown users in 2 min | 48 h | 180 |
| `path_probe` | One request for a listed path | 72 h | 200 |
| `scanner_fingerprint` | User-Agent of a known scanner | 72 h | 200 |
| `http_4xx_flood` | 50 responses with 4xx in 1 min | 1 h | 120 |
| `http_flood` | 600 requests in 1 min from an address, 2400 from a subnet | 12 h | 200 |
| `smtp_bruteforce` | 5 failed SASL logins in 5 min | 24 h | 150 |
| `port_scan` | 6 ports in 10 min, or 25 in 6 h | at most 24 h (evidence can be forged) | 200 |
| `honeypot` | One request for a trap path | scoring default | 250 |
| `timing` | Machine-like regularity | none on its own | 40 |
| `distributed_slow` | Loads, but emits no signals | none | none |

Severity times confidence is added up per address. A ban follows when the sum
within `accumulation_window_secs` (30 min) reaches `ban_severity_threshold` (100).

## Appendix C: Quick Start Checklist

- [ ] Install rustup
- [ ] Build: `cargo build --release -p hiveguard-daemon`
- [ ] Run tests: `cargo test --workspace`
- [ ] Install: `sudo ./scripts/install.sh ./target/release/hiveguard-daemon`
- [ ] Create `/etc/hiveguard/ui-token` (section 4)
- [ ] Edit config: `sudo nano /etc/hiveguard/config.yaml`
- [ ] Set `node.name` to a unique identifier
- [ ] Add your management IPs to `whitelist`
- [ ] Use `enforcer.observe`
- [ ] Configure at least one `source.*` and one `detector.*` plugin
- [ ] Start: `sudo systemctl start hiveguard`
- [ ] Monitor: `sudo journalctl -u hiveguard -f`
- [ ] Validate detections for 1–2 weeks
- [ ] Switch to `enforcer.nftables` when confident
- [ ] Set up Prometheus scraping for `/metrics`
