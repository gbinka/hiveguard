# Request gate

HiveGuard reads access logs, so it bans *after* the application has answered. With the request gate
nginx asks HiveGuard first and the application never sees a refused request. The log pipeline stays as
it is and still does the banning.

```
client ─► nginx ─► URL, User-Agent, Referer ─► gate ─► 204 / 403          (auth_request)
               └─► body of a POST ───────────► gate ─► 403 / back to nginx (X-Accel-Redirect)
               └─► application
```

nginx keeps TLS, HTTP/2, static files and routing. It needs only modules it is built with
(`auth_request`, `rewrite`, `proxy`); tested with 1.20, 1.24 and 1.30.

## What it can and cannot judge

| | |
|---|---|
| One request on its own: probes, scanners, SQL injection, traversal, XSS | yes, by the detectors under `plugins:` with their own configuration |
| Forms, JSON, multipart, XML | yes: `sqli` and `traversal_lfi` by default, plus the rules below |
| Uploads: PHP scripts, PHP code inside files | yes |
| Series: floods, password guessing, distributed scans, error spikes | no, they need history or the status code and stay with the log |

**No size is exempt.** A body below 100 kB is judged at once. Larger ones share a single thread and take turns, one
megabyte each, in constant memory: whoever sends a hundred megabytes waits, a visitor with a form does not. One
whose turn does not come within 15 s is answered `503`, not let through. A payload stretched over more than 128 kB
can escape at a cut between two slices.

Rules that exist only for bodies (detector `request_gate`): a WordPress `rest_route` in the body, PHP code
in a field or file, upload of a PHP script, `system.multicall` with more than five calls.

A refused URL is in the access log (status 403), which is what bans the sender. A refused **body** is in no
log, so the gate hands that signal to the pipeline itself. Reasons and logs name the rule and the field, never
a value: bodies carry passwords and personal data.

## Configuration

```yaml
gate:
  mode: observe            # off (default) | observe | block
  # socket: /run/hiveguard/gate.sock
  # allowed_users: [www-data, nginx]     # whose processes may ask (names or uids)
  # detectors: [detector.path_probe, detector.scanner_fingerprint, detector.sqli,
  #             detector.traversal_lfi, detector.xss, detector.honeypot]
  # block_score: 80        # severity * confidence of one signal
  # workers: 2
  body:
    mode: observe          # off | observe (default) | block, independent of the mode above
    # detectors: [detector.sqli, detector.traversal_lfi]     # also: detector.xss, detector.path_probe
    # observe_paths: ["/wp-admin/", "/wp-json/wp/v2/"]       # editors post markup and code: log only
```

- A detector that is not under `plugins:` is not used here either.
- Whitelisted addresses and trusted ASNs always pass.
- `admin-ajax.php` and `admin-post.php` are open to anonymous visitors, so `observe_paths` does not cover them.
- Unknown keys in `gate:` stop the daemon at startup.
- Older binaries ignore the section.

## nginx

1. `docs/nginx/hiveguard-gate.conf.example` → `/etc/nginx/conf.d/hiveguard-gate.conf`
2. `docs/nginx/hiveguard-gate-server.conf.example` → `/etc/nginx/snippets/hiveguard-gate-server.conf`
3. In each `server {}` to protect, **as the last line**: `include snippets/hiveguard-gate-server.conf;`
4. `nginx -t && systemctl reload nginx`

### Before you switch it on

- **The include goes last.** For a request with a body nginx skips the server-level `if`, `return` and `rewrite`
  written after it, so blocking rules there would stop working. The other way round, a server-level
  `rewrite … last` before it means such URLs are judged without their body.
- **`satisfy any` lets everybody in.** There one passing check is enough and the gate passes ordinary
  requests. Look with `nginx -T | grep -n 'satisfy *any'`; each such place needs its own `auth_request off;`.
- A location with an `auth_request` of its own replaces the gate's.
- `$remote_addr` must be the client (`real_ip` behind a proxy or CDN).
- `client_max_body_size` of the `server` now applies to every upload before that of the location. If a location
  allows more than its server, set the larger value in `/_hg_body` and `/_hg_body_large`.
- Bodies are buffered by nginx before the application gets them, also where `proxy_request_buffering off` is set.
- Large uploads: at most ten at a time from one address (`hg_large`).
- `proxy_pass` without a URI normally forwards the URL as sent. After a body check it forwards the decoded
  and re-encoded one, so `%2F` in a path arrives as `/`. `$request_uri`, which PHP gets, is not affected.
- `location`-level `return` and `rewrite` run before `auth_request`, so what they answer is not judged.

## When something breaks

Requests pass without being judged; the log pipeline still sees them.

| | |
|---|---|
| Daemon stopped or restarting | passes at once |
| Daemon hung | a few requests wait 0.1 s (0.3 s with a body, 20 s with a large one or a `DELETE`), then nginx leaves the gate alone for 10 s (large: 30 s) at a time |
| Too many small bodies at once, a panic in a detector | passes, counted as `skipped` |
| Too many large bodies at once | `503` with `Retry-After`, counted as `busy` (when only observing: passes) |

To switch off: remove the `include` and reload nginx.

## Watching it

- Log: `Request gate hit` with `verdict="would_block"` or `"blocked"`, once a minute per address and detector.
- `hiveguard_gate_requests_total{stage,verdict}`: `stage` is `url` or `body`, `verdict` is `allow`,
  `would_block`, `blocked`, `skipped` or `busy`.
- `hiveguard_gate_duration_seconds{operation}`.

Start with `observe` for both, read the hits for a few days, then set `mode: block`, and `body.mode: block`
after that.

## Tests

`cargo test -p hiveguard-daemon --lib gate`, and end to end with a real nginx in Docker:
`scripts/gate-test/run.py target/release/hiveguard-daemon`.
