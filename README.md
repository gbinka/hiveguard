# HiveGuard

**Distributed intrusion detection and automatic IP banning for Linux servers.**

HiveGuard ingests logs from many sources, scores hostile behaviour across a
suite of detectors, and bans offending IPs through nftables or ipset. Multiple
nodes form a cluster that shares ban records over a QUIC gossip protocol as
conflict-free replicated data (CRDTs), so a single attack seen by one server
protects the whole fleet — consistently and without a central coordinator.

It occupies the same niche as fail2ban, but is built for fleets rather than
single hosts: cross-source scoring instead of per-jail regex counting, a
plugin architecture instead of a fixed feature set, and cluster-wide ban
propagation instead of isolated per-host state.

---

## Why HiveGuard

- **Fleet-wide defense, no central server.** Nodes gossip ban records as CRDTs
  over QUIC/TLS 1.3 with SWIM failure detection and Merkle-tree delta sync. An
  IP banned on one node converges to every peer, and the cluster keeps working
  through network partitions.
- **Scoring, not thresholds-per-jail.** Signals from every source and detector
  accumulate into a per-IP severity score over a sliding window. A slow attack
  spread across SSH, HTTP, and SMTP still trips a ban that no single per-service
  counter would catch.
- **Everything is a plugin.** Sources, detectors, enforcers, threat-intel
  feeds, notifiers, SIEM sinks, and UIs are all plugins behind a stable
  contract. Enable only what you need; add your own without forking the core.
- **Poisoning-resistant clustering.** Per-node trust scoring, corroboration
  thresholds, rate limiting, and quarantine of anomalous reporters guard
  against a malicious or compromised peer injecting bad bans.
- **Operable and observable.** Prometheus `/metrics`, a REST + WebSocket API
  (OpenAPI 3.1), a Unix-socket CLI, and hardened systemd integration
  (sd-notify readiness, watchdog heartbeat).
- **Can answer before the application does.** An optional request gate lets
  nginx ask HiveGuard about each request, including the body of a POST, so a
  refused request never reaches the application.
- **Crash-safe.** Write-ahead log plus periodic CRDT-aware snapshots; bans
  survive restarts and unclean shutdowns.

---

## How it works

```
┌───────────────────────────────────────────────────────────┐
│                      hiveguard-daemon                       │
│                                                             │
│   sources ──▶  pipeline (detect + score)  ──▶  enforcement  │
│  (plugins)         │                            (plugins)   │
│                    ▼                                        │
│               ban store  ◀──▶  persistence (WAL + snapshot) │
│                (CRDT)                                        │
│                    ▲                                        │
│                    ▼                                        │
│             gossip / SWIM  ◀───────────▶  cluster peers     │
│              (QUIC / TLS 1.3)                               │
└───────────────────────────────────────────────────────────┘
```

Log lines enter through **source** plugins, are normalised into events, and
flow through the **pipeline**, where **detector** plugins emit weighted signals.
The **scoring** engine accumulates signals per IP; when a subject crosses the
ban threshold it is written to the **ban store** (a CRDT) and pushed to
**enforcer** plugins. The ban store is persisted (WAL + snapshots) and
replicated to peers over gossip.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design.

---

## Plugin catalog

All capabilities are plugins loaded from the daemon config. Highlights:

| Category   | Plugins |
|------------|---------|
| Sources    | file, firewall, syslog, journald, kafka, nats, rabbitmq, kinesis, cloudwatch |
| Detectors  | **Logins:** ssh-bruteforce, smtp-bruteforce, http-login-bruteforce, http-auth-failure, campaign (one login attack from many addresses)<br>**Probing:** path-probe, scanner-fingerprint, webshell-probe, rest-enumeration, port-scan, honeypot, honeytoken<br>**Payloads:** sqli, traversal-lfi, xss, wp-batch (WordPress REST batch), entropy<br>**Volume and behaviour:** http-flood, http-4xx-flood, error-spike, http-method-anomaly, timing, ua-rotation, distributed-scan, distributed-crawl (flags an attack, never bans), distributed-slow (currently emits no signals)<br>**Rules:** sigma |
| Enforcers  | nftables, ipset, cloudflare, observe (dry-run) |
| Threat intel | abuseipdb, spamhaus, tor, otx, geoip |
| Notifiers  | webhook, abuseipdb-report (shares high-confidence bans, dry run by default); crates for slack, teams, discord, telegram, pagerduty and email exist but no daemon build links them yet |
| SIEM sinks | syslog, elastic, splunk, datadog |
| Scoring    | scoring-default |
| UI         | ui-rest (REST + WebSocket API), ui-tui (terminal), ui-web (WASM SPA, in progress) |

### Autonomous AI pentest agents

HiveGuard also detects part of the traffic of autonomous, LLM-driven attack
frameworks such as ARTEX: reconnaissance, common injection attempts and the
probing that surrounds them, including from agents that pose as an ordinary
browser. Several detectors contribute to one score, so an agent does not have to
match a single known signature.

This covers some of these attacks, not all. HiveGuard sees what the logs show;
it complements patching, application hardening and a WAF, and does not replace
them.

### Request gate

Reading logs means banning *after* the application has answered. With the
optional `gate:` section, nginx asks HiveGuard first (`auth_request`): URL,
headers and request bodies are judged by the payload and probing detectors, and
what is refused gets a 403. It is off by default; start with `mode: observe`, which
only logs. If the daemon is stopped or hangs, requests pass and the log pipeline
still sees them.
Setup, limits and nginx pitfalls: [`docs/REQUEST_GATE.md`](docs/REQUEST_GATE.md).

---

## Quick start

### Build

```bash
cargo build --release -p hiveguard-daemon
```

The pinned toolchain is in [`rust-toolchain.toml`](rust-toolchain.toml)
(Rust 1.91.1). `rustup` will select it automatically. A C/C++ compiler, `cmake`
and `pkg-config` are needed as well.

The default build covers a typical server. Message queues, cloud log sources,
ipset, Cloudflare, Sigma, most threat-intelligence feeds and the SIEM sinks need
`--features distribution-enterprise`.

### Install

```bash
# creates the service user, directories, systemd unit and /etc/hiveguard/config.yaml
# (from config.example.yaml)
sudo ./scripts/install.sh ./target/release/hiveguard-daemon

# token for the REST API and web panel
openssl rand -hex 32 | sudo install -m 0640 -o root -g hiveguard /dev/stdin /etc/hiveguard/ui-token

sudo nano /etc/hiveguard/config.yaml     # whitelist your own address first
sudo systemctl start hiveguard
```

The example config bans through nftables. To watch first, replace the
`enforcer.nftables` entry with `- id: enforcer.observe` (without its `config:`).

### Docker

```bash
docker build -t hiveguard .
docker run -d \
  --network host \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --cap-add DAC_READ_SEARCH \
  -v /etc/hiveguard:/etc/hiveguard \
  -v /var/lib/hiveguard:/var/lib/hiveguard \
  -v /var/log:/var/log:ro \
  hiveguard
```

The image has no `journalctl`: read SSH logins with `source.file.ssh`. Details in
the [manual](docs/MANUAL.md#docker-install).

---

## Configuration

Configuration is a single YAML file. See
[`config.example.yaml`](config.example.yaml) for every option with defaults and
inline documentation. A minimal shape:

```yaml
node:
  name: "web-prod-01"
  data_dir: "/var/lib/hiveguard"
  listen_gossip: ""                  # single server; for a cluster see "Clustering"

whitelist:                           # never banned; put your own address here
  - "127.0.0.0/8"
  - "10.0.0.0/8"

plugins:
  # Required: one scoring engine and at least one enforcer.
  - id: scoring.default
    config:
      ban_severity_threshold: 100
      default_ban_duration_secs: 86400
  - id: enforcer.observe             # dry run; switch to enforcer.nftables to block

  # What to read
  - id: source.journald
    config:
      units: ["ssh.service"]         # sshd.service on RHEL-like systems
  - id: source.file.nginx
    config:
      path: "/var/log/nginx/access.log"

  # What to look for (excerpt of the catalog above)
  - id: detector.ssh_bruteforce
    config:
      threshold: 5
      window_secs: 300
  - id: detector.path_probe
  - id: detector.scanner_fingerprint

  # REST API, web panel, /metrics
  - id: ui.rest
    config:
      bind_addr: "127.0.0.1:8443"
      auth_token: "${file:/etc/hiveguard/ui-token}"
```

| Section       | Purpose |
|---------------|---------|
| `node`        | Identity, gossip address, data directory, seed peers, cluster mode |
| `whitelist`   | IP/CIDR ranges that are never banned |
| `trust`       | Cluster trust scoring and corroboration thresholds |
| `persistence` | Snapshot interval and WAL sync mode |
| `agent`       | Agent API: extra log files and journal units it may read, scan limits |
| `gate`        | Request gate: judge requests before the application sees them (off by default) |
| `plugins`     | Everything that does the work: sources, detectors, scoring, enforcers, UI, notifiers, sinks |

The top-level sections `sources`, `detectors`, `scoring` and `enforcement` come
from before the plugin system. They are still parsed but no longer used;
`cargo run -p hiveguard-migrate-config -- -i old.yaml -o new.yaml` converts them.

---

## CLI

HiveGuard exposes a Unix-socket CLI for management:

```bash
hiveguard -c /etc/hiveguard/config.yaml status
hiveguard -c /etc/hiveguard/config.yaml ban 192.0.2.10 -t 24h -r "manual"
hiveguard -c /etc/hiveguard/config.yaml unban 192.0.2.10
hiveguard -c /etc/hiveguard/config.yaml list-bans --limit 50
hiveguard -c /etc/hiveguard/config.yaml top --threats 10
hiveguard -c /etc/hiveguard/config.yaml export --format json
hiveguard -c /etc/hiveguard/config.yaml whitelist add 10.0.0.0/8
```

---

## REST API and web panel

With the `ui.rest` plugin loaded, HiveGuard serves an HTTP + WebSocket API under
`/api/...` on its configured `bind_addr` (default `127.0.0.1:8443`).

- **Contract:** [`plugins/ui-rest/openapi.yaml`](plugins/ui-rest/openapi.yaml)
  (OpenAPI 3.1) is the source of truth for the operator endpoints and payloads;
  the agent endpoints under `/api/agent/*` are specified in
  [`docs/AGENT_API.md`](docs/AGENT_API.md).
- **Auth:** Bearer token (`Authorization: Bearer <auth_token>`). Only
  `GET /api/health` and `GET /metrics` answer without one. An optional second,
  read-only token (`agent.read_token_file`) cannot ban, unban or change
  anything.
- **Live updates:** WebSocket at `/api/stream`, with the same token.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8443/api/stats
curl http://127.0.0.1:8443/metrics
```

A standalone React web panel is maintained in [`web-panel/`](web-panel/), outside
the Rust workspace. It is a pure API client; serve its build output
through the `ui.rest` `static_dir` option or host it separately and whitelist
its origin via `cors_origins`.

### Agent API and MCP server

`ui.rest` also serves a read-mostly analysis surface for AI agents and analysts
under `/api/agent/*` (give agents the read-only token): a one-call `overview`, filtered bans
and detection signals, query and statistics over the logs the daemon already
tails (plus allow-listed extra files and journal units from the top-level
`agent:` section), per-IP profiles, the plugin catalogue, a config dry-run
validator and a Server-Sent Events stream (`/api/agent/stream`). See
[`docs/AGENT_API.md`](docs/AGENT_API.md).

[`tools/mcp/`](tools/mcp/) contains a stdio MCP server (Python ≥ 3.10, stdlib
only) that exposes every agent endpoint as an `hg_*` tool, either against a local
API or over SSH. Write tools are disabled unless `HG_MCP_ALLOW_WRITE=1`.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8443/api/agent/overview
```

### Selected Prometheus metrics

| Metric | Type | Description |
|--------|------|-------------|
| `hiveguard_active_bans` | Gauge | Current active bans |
| `hiveguard_peer_count` | Gauge | Cluster peers |
| `hiveguard_events_processed_total` | Counter | Events processed, by source |
| `hiveguard_bans_created_total` | Counter | Bans created, by detector |
| `hiveguard_detection_signals_total` | Counter | Detection signals, by detector |
| `hiveguard_event_processing_duration_seconds` | Histogram | Event processing latency |
| `hiveguard_enforcement_duration_seconds` | Histogram | Enforcement latency |
| `hiveguard_under_attack` | Gauge | 1 while a distributed attack is under way, by detector |
| `hiveguard_gate_requests_total` | Counter | Requests judged by the gate, by stage and verdict |

---

## Clustering

Nodes are identified by a blake3 fingerprint of their Ed25519 public key,
generated on first start and stored under `<data_dir>/identity/`. In `strict`
mode, seed peers are pinned by fingerprint; in `auto-accept` mode, any peer at a
seed address is trusted (development only).

Gossip runs over QUIC (UDP, default port `7946`) — open it between peers in your
firewall, and only between peers. For a small cluster of your own servers, list
each peer's fingerprint under `founder_nodes` and set `trust.ban_threshold: 1.0`
so a single trusted peer's ban is enforced without additional corroboration.

```yaml
node:
  listen_gossip: "0.0.0.0:7946"      # QUIC/UDP
  cluster_mode: strict               # strict | auto-accept
  seeds:
    - address: "10.0.1.1:7946"
      fingerprint: "REPLACE_WITH_NODE_FINGERPRINT_HEX_64_CHARS"
  founder_nodes:
    - "REPLACE_WITH_NODE_FINGERPRINT_HEX_64_CHARS"

trust:
  ban_threshold: 1.0
```

---

## Workspace layout

Core crates:

| Crate | Description |
|-------|-------------|
| `hiveguard-core` | Models, detectors, scoring, ban store, persistence, CRDT, HLC, trust, anti-poisoning |
| `hiveguard-ingest` | Built-in log source parsers with file tailing |
| `hiveguard-net` | QUIC transport, SWIM membership, gossip engine, Merkle digest sync |
| `hiveguard-enforce` | Enforcement backend primitives |
| `hiveguard-plugin-api` | Stable plugin contract: traits, manifest, registry, context |
| `hiveguard-host` | Plugin runtime: discovery, validation, instantiation, supervision |
| `hiveguard-config` | Core configuration model |
| `hiveguard-daemon` | Main binary: pipeline, CLI, systemd integration |
| `hiveguard-ui` | Render-agnostic UI library shared by ui-tui and ui-web |

Plugins live under [`plugins/`](plugins/); each is an independent crate with its
own `schema.json` and `README.md`. Outside the Rust workspace:
[`web-panel/`](web-panel/) (React panel), [`tools/mcp/`](tools/mcp/) (MCP server
for the Agent API) and [`scripts/upgrade/`](scripts/upgrade/) (guarded upgrade
packages).

---

## Building and testing

```bash
cargo build --release -p hiveguard-daemon
cargo test --workspace
cargo clippy --workspace

# Python helpers (stdlib unittest)
(cd scripts/upgrade && python3 -m unittest discover)
(cd tools/mcp && python3 -m unittest discover tests)
```

---

## Security

- Keep the `ui.rest` `bind_addr` on localhost (or behind a reverse proxy /
  firewall) and set a strong `auth_token`.
- Restrict the gossip port (`7946/udp`) to cluster peers only.
- `/metrics` is unauthenticated by design — do not expose it publicly; scrape it
  over localhost or a private network.
- Never commit real config: `config.yaml`, node identity keys, and tokens are
  git-ignored. Only `config.example.yaml` (with placeholders) is tracked.
- Keep deployment-specific notes (real host names, SSH users, IP addresses) in
  `README.local.md` at the repository root; it is git-ignored. Tracked files use
  placeholders such as `node-a.example.org` and documentation/CGNAT addresses.

### Audit fixes (2026-10-04)

The unverified User-Agent bot policy `allow` now behaves as `monitor`. The
`detector.distributed_slow` plugin remains loadable but emits no ban signals:
ordinary traffic from one subnet is not sufficient evidence for a subnet ban.
Previously stored subnet bans remain and need an operator's review.

All new bans, including manual bans and imports, respect overlapping whitelist
entries. nftables updates are atomic, retain covered host bans, and are retried
by full reconciliation every 60 seconds. Administrative errors distinguish a
saved intent awaiting firewall retry from a successful application.

Remote bans default to minimum prefixes `/24` (IPv4), `/48` (IPv6), and a maximum
lifetime of 86400 seconds; permanent remote bans are rejected. Configure these
under `trust.remote_min_prefix_v4`, `trust.remote_min_prefix_v6`, and
`trust.remote_max_ttl_secs`. Quorum counts independent originators, requiring
direct connections to enough reporting nodes; relays do not add votes.
Administrative unban persists a **local** cutoff against older remote records.
Cluster-wide signed revocations and durable forwarding of original signatures
remain future protocol work; apply cluster-wide unbans on every relevant node.

### Audit fixes (2026-11-20): spoofable port-scan evidence

`detector.port_scan` counts `[UFW BLOCK]` lines from `source.firewall`; a bare
SYN or UDP datagram is enough for such a line, so the source address can be
forged. Bans that rest only on this evidence are now **unverified**: capped at
24 h (1 h before release 20261218), never escalated to a subnet or a repeat-offence ban, and kept on the node
that issued them (`scoring.default` `unverified_source_detectors` /
`unverified_source_max_ban_secs`, see its README; `port_scan` and
`port_scan_slow` left the default `escalation_detectors`).

- `trust.local_only_detectors` (default `[port_scan, port_scan_slow]`): bans
  whose source is one of these detectors are never announced, never served in
  anti-entropy diffs and refused when a peer sends one. `[]` restores
  replication.
- `node.protect_infrastructure` (default `true`): the addresses of `node.seeds`
  (host names resolved once at startup), of connected peers pinned by
  fingerprint or listed in `founder_nodes`, and the resolvers of
  `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf` are never banned,
  by any detector, remote peer or `hiveguard ban`. Existing bans covering them
  are revoked. The protection is runtime-only: it is not written to the WAL or
  snapshot, not listed by `whitelist list`, and is logged at startup
  (`infrastructure protection: never banning these addresses`). Unpinned
  `auto-accept` peers are not protected. Other integrations (payment gateways,
  monitoring) still belong in `whitelist:`.

Both keys are new in the core config, which ignores unknown keys, so older
binaries simply ignore them; the two `scoring.default` keys are rejected by
older builds (deploy the binary first). The nftables `input` drop rule still
drops replies of connections the server opened to a banned address; accepting
`ct direction reply` traffic needs a matching change in `scripts/upgrade`
(its table inspection refuses any non-drop rule in the managed chain).

New snapshots use format V4 and read V1–V3. Back up the data directory before
upgrading; older binaries cannot read V4 or the new revocation WAL entry.
For syslog, remote collectors without mTLS now require an explicit
`trusted_senders` allowlist (see the source-syslog plugin README). Source health
shows task status; it does not certify end-to-end log delivery. SSH parsing
still does not deduplicate `Invalid user` and `Failed password` from one attempt.

The legacy Rules editor is disabled because it did not change active plugin
configuration. Configuration writes validate core settings and plugin schemas,
replace the file atomically, and take effect after restart. QUIC/TLS dependencies
were updated; older AWS/NATS/CTI dependency branches still need separate upgrades.

---

## Disclaimer

HiveGuard is provided on a **best-effort basis, "AS IS", without warranty of any
kind**, express or implied, including but not limited to the warranties of
merchantability, fitness for a particular purpose, and non-infringement. It is a
security tool that interacts with firewalls, log data, and network services; it
may contain bugs and can never guarantee complete protection.

To the maximum extent permitted by applicable law, the authors and contributors
**accept no liability** for any claim, damages, or other loss — including, without
limitation, security breaches, service disruption, data loss, or damages arising
from vulnerabilities, misconfiguration, or failure of the software — whether in an
action of contract, tort, or otherwise, arising from or in connection with the
software or its use. You are solely responsible for evaluating its suitability and
for operating it safely in your environment. See the [MIT](LICENSE-MIT) and
[Apache-2.0](LICENSE-APACHE) license texts for the full warranty disclaimer and
limitation of liability.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  http://www.apache.org/licenses/LICENSE-2.0)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or
  http://opensource.org/licenses/MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

---

## Contributing

Issues and pull requests are welcome. Please run `cargo fmt`, `cargo clippy`,
and `cargo test --workspace` before submitting.
