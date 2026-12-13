# detector.honeytoken

Canary tokens with cross-IP linkage. The web server plants fake secrets
("lures") in decoy responses; HiveGuard bans whoever *presents* one of them
later, and — with ip-tokens — links the address that read the lure to the
address that used it. Logic: `hiveguard-core/src/detectors/honeytoken.rs`.

## Why / threat model

LLM-driven attack agents read server responses and act on what they find;
classic scanners do not. Agents take planted fake secrets as genuine in a large
share of runs and keep using them even when they suspect a decoy. They also
rotate residential-proxy exits per request, so the address that *reads* a
planted credential is usually not the address that *uses* it.

A canary token is therefore

- a near-zero-false-positive signal that something acted on response content
  (nobody but a reader of the lure knows the string), and
- when the token encodes the address it was served to (an **ip-token**),
  proof that two addresses belong to one actor — linkage that survives proxy
  rotation.

The web server serves the lures (see
[`docs/nginx/hiveguard-honeytoken.conf.example`](../../docs/nginx/hiveguard-honeytoken.conf.example));
HiveGuard only reads logs.

## Tokens

- **Static tokens** (`tokens`): fixed strings — a fake API key, a fake user
  name, a fake secret path component. Case-sensitive substring match.
- **ip-tokens** (`ip_token_prefix`): `<prefix><a>x<b>x<c>x<d>z`, e.g.
  `hgc100x64x1x2z` for a lure served to `100.64.1.2`. nginx builds it with a
  `map` on `$remote_addr`. A tail with an octet > 255, a missing `z` or more
  than three digits is not a token. `<prefix>0x0x0x0z` (the nginx map default,
  e.g. for IPv6 clients) is a sighting without an origin.

## Where tokens are looked for — the two sighting kinds

| Event | Credential field | URL fields |
|---|---|---|
| `HttpRequest`, `Http4xx`, `Http5xx` | `remote_user` (Basic auth user name) | `path` (raw and once percent-decoded), `referer` (raw and once decoded), `user_agent` |
| `AuthFailure`, `AuthSuccess`, `SmtpAuthFailure` | `user` | — (`raw_line` is never scanned) |

- **Credential sighting** → `ban_duration_secs` (default 7 days). Strong: a
  browser never sends a Basic-auth or SSH user name on its own.
- **URL sighting** → `url_ban_duration_secs` (default 24 h). Weaker: a URL can
  be planted on a third-party page so that innocent browsers request it — the
  same known limitation as honeypot paths.

Signals: severity 250, confidence 1.0 (bans alone), detector name
`honeytoken`, subject `/32` (IPv6: `/ipv6_prefix`, default `/64`). The same
(source, token) is signalled at most once per 60 s (a blocked client keeps
retrying). Whitelisted presenters get nothing at all.

## Lure paths and linkage

Requests to a `lure_paths` prefix (matched on the normalised path, so
`//panel-backup/./x` counts) are **lure fetches**: the fetcher address is
remembered for `link_memory_secs` (bounded by `max_lure_fetchers`, two
generations). A lure fetch is not signalled by this plugin — list the path in
`detector.honeypot` too if the fetch itself should ban.

- **Static** tokens in a lure fetch's own path (and in a `Referer` that points
  at a lure path) are *not* sightings: a lure URL may legitimately contain one.
- **ip-tokens always count**, also on a lure path: the server never publishes a
  URL carrying an ip-token, so presenting one is always acting on lure content.
  This is why `lure_paths` may (and in the example does) cover the fake admin
  URL planted in the lure, e.g. `/panel-backup/login?key=<ip-token>`. Such a
  replay is a URL sighting *and* is recorded as a lure fetch.
- A token in `remote_user` counts on any path.

When an ip-token is presented by address P and encodes origin O:

- O == P → reason `… (ip-token, served to this address)`, one signal.
- O != P → **linkage**: `WARN honeytoken linkage: lure served to O was
  presented by P`, P's reason gets `lure was served to O`, and O gets a second
  signal (`/32`, severity 250, confidence 0.9, `origin_ban_secs`, reason
  `Lure served to this address was used from P (same actor)`) **only if**
  `origin_ban_secs > 0`, O is not whitelisted, O is a global unicast address
  (0/8, loopback, RFC 1918, link-local, multicast, 240/4 refused; CGNAT
  accepted) **and O is a recorded lure fetcher**.

The last condition is the **anti-forgery rule**: anybody can fabricate an
ip-token for any address; without it an attacker could get an arbitrary
address (a competitor, a search engine, a DNS resolver) banned by sending one
request. With it, only an address that actually fetched a lure within
`link_memory_secs` can be named. With `lure_paths: []` the origin is never
signalled (linkage is only logged and put into P's reason). Linked tokens whose
origin is not a recorded fetcher are counted as `unverified_origins`.

## Config

| Key | Default | Meaning |
|---|---|---|
| `tokens` | `[]` | static canary strings; each 8–128 chars of `[A-Za-z0-9_.-]`, at most 64, unique |
| `ip_token_prefix` | unset | 3–32 chars of `[A-Za-z0-9_-]`; enables ip-tokens |
| `lure_paths` | `[]` | path prefixes (must start with `/`) under which lures are served |
| `ban_duration_secs` | `604800` | ban for a credential sighting |
| `url_ban_duration_secs` | `86400` | ban for a URL sighting |
| `origin_ban_secs` | `86400` | ban for a verified origin; `0` = never signal the origin |
| `link_memory_secs` | `604800` | how long a lure fetcher is remembered (60 s – 90 days) |
| `max_lure_fetchers` | `50000` | most lure fetchers remembered |
| `ipv6_prefix` | `64` | presenter ban prefix for IPv6 (0/128 = per address, else 48–128) |

At least one of `tokens` / `ip_token_prefix` is required (schema and `init`).
Unknown keys are rejected.

```yaml
plugins:
  - id: detector.honeytoken
    config:
      tokens:
        - "${file:/etc/hiveguard/secrets/canary-1}"   # one token per file
      ip_token_prefix: "hgc"
      lure_paths: ["/panel-backup/"]
      origin_ban_secs: 86400
```

### Secrets

Values may use `${file:/path}` / `${env:VAR}` like other plugins' secrets. The
loader resolves placeholders recursively, **array items included**, before the
schema check, so the resolved token is validated. One placeholder yields one
string (file contents, trimmed): use one file per token — a file holding
several tokens is *not* split. Schema and `init` error messages name the entry
(`tokens[2]`) but never quote its value.

## Choosing tokens

- Unique, random-looking, ≥ 16 characters, never used anywhere real (no real
  key format that a secret scanner or a provider would act on).
- Do **not** commit real tokens to a public repository; keep them in
  `${file:…}` secrets on the host. Everything in this repository is a
  placeholder.
- Rotate after an incident (a published token stops being a secret).
- The evidence hash is `blake3("honeytoken:…:<field>:<token>")`; short tokens
  could be brute-forced from it, another reason for long ones.

## Interplay

- **`detector.honeypot`**: list the lure path there as well for an immediate
  ban of the fetcher. Note that this also bans the origin before it can use the
  token, so the linkage then shows up only when the token is replayed from
  another (proxy) address — which is exactly the interesting case.
- **Cluster**: bans replicate like any detector ban, subject to the cluster's
  rules (`trust.remote_max_ttl_secs`, prefix limits). Put `honeytoken` into
  `trust.local_only_detectors` to keep them local.
- **Reverse proxies / CDNs**: ip-tokens need the real client address in
  `$remote_addr` (nginx `real_ip`); otherwise every lure encodes the proxy's
  (private) address and no origin is ever signalled.

## Privacy

Reasons (logs, panel, notifiers, peers) never contain the token, the user name
or the path — only the field name, the token's index in `tokens` (`#0` = first
entry) or `ip-token`, and for ip-tokens the address the lure was served to. The
`WARN honeytoken sighting` log line carries the same information.

## Counters

`HoneytokenPlugin::stats()` / `HoneytokenDetector::stats()`: credential and URL
sightings, linkages, origins signalled, unverified origins, deduplicated
sightings, lure fetches. (Plugin metrics do not reach `/metrics`; the WARN
lines are the operator-visible trail.)

## Limits

- Agents instructed to distrust secrets will not use them; this is a
  high-precision, not a high-recall, detector.
- POST bodies are not logged: the token must travel in the URL, a Basic-auth
  user name, an SSH/SMTP user name, the `Referer` or the `User-Agent`. Plant
  lures whose natural use is one of those (an admin URL with a `key=`
  parameter, `DB_USER` / `SSH_USER`, Basic-auth credentials).
- URL sightings can be induced for innocent browsers (planted links): keep
  `url_ban_duration_secs` modest.
- The origin ban rests on the lure-fetcher record, and a lure fetch can be
  induced too: somebody who knows a victim's IPv4 address and gets the
  victim's browser to request a lure path (an embedded image on a page the
  victim opens) can then present a forged ip-token naming the victim, who is
  banned for `origin_ban_secs`. Whitelist your own addresses, keep
  `origin_ban_secs` short, or set it to `0` to keep the linkage as a
  log-only finding (the presenter is banned either way).
- ip-tokens encode IPv4 only; IPv6 lure readers get `<prefix>0x0x0x0z`.
