# detector.path_probe

Detects requests to suspicious paths like `/wp-login.php` and `/.env`.

## Config example

```yaml
plugins:
  - id: detector.path_probe
    name: web-probe
    config:
      paths: ["/wp-login.php", "/xmlrpc.php", "/.env", "/phpmyadmin", "/wp-admin"]
      ban_duration_secs: 259200
```

A single hit bans (severity 200 × confidence 0.95): `ban_duration_secs`
(default 72 h) for a path, segment, exact-path or traversal match,
`query_ban_duration_secs` (default 6 h, capped at `ban_duration_secs`) for a
`query_patterns` match. The shorter query ban is deliberate: a lone SQLi/XSS
token is weaker evidence than a request for `/.env` — search-engine crawlers
follow URLs an attacker planted elsewhere
(`/catalogsearch/result/?q=…updatexml(…)`), and SQL injection often arrives
through residential proxies / mobile CGNAT addresses shared with real users.
sqlmap is still banned at its first payload; an address that comes back
after the ban is lengthened by `scoring.default`'s recidive policy (6 h →
24 h → 4 d → 16 d → 30 d with the defaults; if its previous ban was longer,
e.g. 72 h, the next one is 4 × that).

Matching runs on the raw request target **and** on the normalised path (`hiveguard_core::http_path`):
query/fragment cut, one percent-decode, `//` merged, `/./` dropped, `..`
resolved without climbing above the root. So `//xmlrpc.php`, `/%78mlrpc.php`,
`/./xmlrpc.php` and `/..%2f.claude%2f.credentials.json` match like their
canonical forms. Attack patterns are also checked after a second decode
(`%252e%252e%252f`).

| key | match | default |
|---|---|---|
| `paths` | `starts_with` on the raw target (query included) or on the normalised path, case-sensitive | `/wp-login.php /xmlrpc.php /.env /phpmyadmin /wp-admin` |
| `segment_paths` | case-insensitive, anywhere in the normalised path (also after a second decode, and in the raw path), on a **segment boundary**: the pattern starts a segment and is followed by end, `/`, `.`, `-`, `_` or `~` | `/.git /.svn /.hg /.env /.aws /.ssh /.DS_Store /.htpasswd /vendor/phpunit /.claude /.docker /.npmrc /.netrc /.pypirc /.gitconfig /@fs/` |
| `query_patterns` | case-insensitive substring of the query **and of the path**: raw, after one and two percent-decodes, and SQL-folded (`+` = space, `/**/` comments and whitespace runs = one space) | LFI/RCE: `pearcmd peclcmd allow_url_include auto_prepend_file /etc/passwd /proc/self/environ win.ini ..%2f php://filter php://input jndi:`; SQLi: `union all select`, `union distinct select`, `union select null`/`0x`/`1`/`'`/`"`/`(`/`@@`/`char(`/`concat`/`md5(`, `extractvalue(`, `updatexml(`, `information_schema`, `concat(0x`, `sleep(`, `benchmark(`, `waitfor delay`, `dbms_pipe.receive_message(`, `' or '1'='1`, `" or "1"="1`, `' or 1=1`; XSS: `<script` |
| `exact_paths` | normalised path, trailing `/` ignored, case-insensitive, exact | `/mcp /api/mcp /v1/models` plus root-level fingerprinting / secret files (`/composer.json`, `/package.json`, `/server-status`, `/phpinfo.php`, `/actuator/env`, `/.vscode/sftp.json`, `/docker-compose.yml`, `/terraform.tfstate`, `/wp-config.php.bak` … full list in `schema.json`), and `/zzz-nonexistent-xyz123` (the ARTEX LLM attack-agent framework's control request before fuzzing, see below); extend with `extra_exact_paths` |
| `upload_script_dirs` | a server-side script (`.php .phtml .phar .jsp .asp` …, also `x.php/extra`) requested anywhere below one of these directories — a webshell lookup or the use of a dropped one | `/wp-content/uploads/ /sites/default/files/ /pub/media/ /media/custom_options/` (`[]` = off) |
| `detect_traversal` | a `..` segment that climbs above the root (after one or two decodes): `/cgi-bin/.%2e/.%2e/bin/sh`, `/../../etc/hosts` | `true` |

A list set in the config **replaces** the built-in one. To add patterns
without copying (and later missing updates of) the defaults use
`extra_paths`, `extra_segment_paths` and `extra_query_patterns`: they are
appended to whatever list is in effect (the default or your override).
`segment_paths`, `query_patterns` and `exact_paths` are **on by default even
when `paths` is overridden**; set a list to `[]` to disable it.
`ipv6_prefix` (default `128` = per address; `48..128` allowed) widens the
IPv6 ban subject.

Examples caught: `/kontakt/.git/config`, `/app/.env.bak`, `/%2egitconfig`,
`/.claude/.credentials.json` (also via `/../` or `%2e%2e%2f`),
`/@fs/etc/passwd?raw??` (Vite), `/.docker/config.json`,
`/?pagename=templates%252f%252e%252e…/usr/lib/php/peclcmd`,
`/cgi-bin/php-cgi?-d+allow_url_include%3d1…`, `?file=..%2f..%2fetc%2fpasswd`,
`${jndi:ldap://…}`, `?cat=5' UNION ALL SELECT NULL--`,
`?id=1/**/UNION/**/SELECT/**/NULL`, `?p=1 AND EXTRACTVALUE(…CONCAT(0x7e…))`,
`?q=<script>`, `/mcp`.

Why the defaults are safe (no false positives expected):

- Segment patterns are dot-directories / files that are never linked from a
  site (VCS metadata, credentials, macOS metadata, `vendor/phpunit` which only
  exists in dev installs); the boundary rule keeps `/.github/`,
  `/.gitignore-tips`, `/.environment` out.
- Query patterns are exploit primitives (PEAR/PECL LFI→RCE, PHP-CGI argument
  injection, traversal to system files, PHP stream wrappers, Log4Shell). A
  plain `../` is **not** a pattern (some apps pass relative return paths);
  `..%2f` only appears when traversal is URL-encoded. Residual risk: a site
  search for the literal text `/etc/passwd` or `win.ini` (e.g. a Linux
  tutorial blog) — override `query_patterns` there.
- SQL patterns are multi-word injection tokens. A shop search
  (`/catalogsearch/result/?q=…`), Drupal/Omeka search or a library catalogue
  gets plain words, so `select` or `union` alone never match, and neither
  does `union select` followed by an ordinary word (a catalogue search for
  "European Union select committee" is legitimate). `pg_sleep 15` without
  a parenthesis (poisoned URLs followed by search-engine crawlers) does not
  match `sleep(`. Residual risk: a search for a literal `sleep(` /
  `benchmark(` / `<script` / `information_schema` (a programming blog) —
  override `query_patterns` there. `waitfor delay` needs both words.
- Query patterns are also looked for in the path, so `/@fs/etc/passwd` or
  `/x/union%20all%20select…` match; a page whose path legitimately contains
  e.g. `win.ini` or `information_schema` would need an override.
- `detect_traversal` flags only `..` that escapes the root. Browsers and
  normal HTTP libraries resolve dot segments before sending; a crawler with
  a broken URL joiner could still send `/../img.png` — set
  `detect_traversal: false` if that shows up.
- `batch/v1` is deliberately absent: the WordPress block editor calls
  `/wp-json/batch/v1`.
- `exact_paths` targets reconnaissance for exposed MCP servers and
  OpenAI-compatible LLM APIs. Exact matching means `/mcp-news` or
  `/blog/mcp` never match. **Set `exact_paths: []` on hosts that serve MCP or
  an LLM API.** Not included on purpose: `/.well-known/mcp` and `/llms.txt`
  (legitimate discovery files AI agents fetch on behalf of users) and `/sse`
  (too generic, used by real streaming endpoints).
- `/zzz-nonexistent-xyz123` (2026-12, FBI IC3 PSA 2026-12-05) is the request
  the ARTEX LLM attack-agent framework sends before fuzzing to learn what a
  404 looks like. It is in `exact_paths` (single hit = `ban_duration_secs`,
  like the other single-purpose recon paths there) rather than in the soft
  tier: it is a tool fingerprint nobody requests by accident, and exact
  matching keeps e.g. `/zzz-nonexistent-xyz1234` out. Hosts whose config
  sets `exact_paths:` explicitly add it with
  `extra_exact_paths: ["/zzz-nonexistent-xyz123"]`.

```yaml
  - id: detector.path_probe
    config:
      paths: ["/wp-login.php", "/xmlrpc.php", "/.env", "/phpmyadmin", "/wp-admin"]
      segment_paths: ["/.git", "/.svn", "/.hg", "/.env", "/.aws", "/.ssh", "/.DS_Store", "/.htpasswd", "/vendor/phpunit"]
      query_patterns: ["pearcmd", "peclcmd", "allow_url_include", "auto_prepend_file", "/etc/passwd", "/proc/self/environ", "win.ini", "..%2f", "php://filter", "php://input", "jndi:"]
      exact_paths: ["/mcp", "/api/mcp", "/v1/models"]
      ipv6_prefix: 128
      ban_duration_secs: 259200
      query_ban_duration_secs: 21600   # query_patterns hits (default 6 h)
```

Extending the defaults (needs a binary from 2026-10-22 or later; older
binaries reject the `extra_*` / `detect_traversal` keys):

```yaml
  - id: detector.path_probe
    config:
      paths: ["/phpmyadmin", "/.env"]          # replaces the default prefixes
      extra_segment_paths: ["/.kube", "/.config/gcloud"]
      extra_query_patterns: ["file:///", "union select"]
      detect_traversal: true
```

## 2026-11-27: targeted (low-volume) exploitation

Additions aimed at attackers that fingerprint a site with a few requests and
then send one tailored exploit instead of a dictionary scan:

- `query_patterns` defaults gained template injection (`{{7*`, `${7*`,
  `__class__`), command injection / reverse shells (`/dev/tcp/`, `bash -i`,
  `wget http`, `curl http`, `/bin/sh`, `cmd.exe`), PHP code injection
  (`<?php`, `<?=`, `base64_decode(`, `shell_exec(`, `passthru(`, `phpinfo()`),
  SSRF targets (`169.254.169.254`, `metadata.google.internal`, `gopher://`),
  obfuscated Log4Shell lookups (`${::-`, `${lower:`, `${env:`, `ldap://`) and
  sqlmap boundary probes (`order by 1-- `, `order by 1000`, `and (select `).
- With `detect_traversal` on, `../../` or `..\..\` inside the **query**
  (raw or after one / two decodes) is a query-pattern hit
  (`?f=..%2f..%2fwp-config.php`). A `..` in the path is still judged only by
  whether it escapes the root.
- SQL folding also removes `#…` / `--…` line comments that end in a newline
  (`UNION%23x%0ASELECT`), and nginx's `\x22` / `\x5C` log escapes are decoded
  before matching, so patterns containing `"` work on real log lines.
- Query-pattern bans stay short (`query_ban_duration_secs`, 6 h): these
  payloads usually arrive through rotating residential proxies, one or two
  requests per address, so the ban cannot stop the campaign — block the
  payload inline in the web server as well.


## 2026-11-28: base64, Referer, soft reconnaissance, payload waves

- **Base64** (`inspect_base64`, default `true`): tokens of at least 16
  characters of the standard or URL-safe alphabet (both upper- and lower-case
  letters present) in the query and the path are decoded; when the result is
  mostly printable text, `query_patterns` and the query traversal check run on
  it (`?a=Li4vLi4vZXRjL3Bhc3N3ZA==` = `../../etc/passwd`,
  `data:text/plain;base64,PD9waHAg…`). The *presence* of base64 is never a
  signal: Google Analytics linkers (`_gl=`), Magento `uenc` return URLs, JWTs
  and signed links carry it on ordinary requests. On 1.9 M real log lines this
  matched 5 863 attack requests and nothing else.
- **Referer** (`inspect_referer`, default `true`): a `Referer` that is not a
  browser URL (`http://`, `https://`, `android-app://`) is a tool-set header
  and is checked with `query_patterns` (`Referer: ${jndi:ldap://…}`). Browser
  referers are never inspected — otherwise a third-party page could get its
  visitors banned by linking to the site from a crafted URL. Needs the nginx
  parsers of `source.file` / `source.syslog`, which now fill `referer`.
- **Soft reconnaissance** (`soft_paths`, `soft_query_patterns`,
  `soft_window_secs`, `soft_ban_duration_secs`): fingerprinting requests that
  are not proof alone (`/readme.html`, `/license.txt`, `/CHANGELOG.txt`,
  `/magento_version`, `/wp-json/wp/v2/users`, `?rest_route=/wp/v2/users`,
  `&author=`, `/swagger.json`, `/openapi.json`, `/actuator`, `/.htaccess`, …).
  Each *distinct* soft pattern a source hits in the window is worth 36 points
  (severity 40 × 0.9), so three different ones reach the default threshold
  and ban for 24 h; repeating one path never adds up. Keep
  `soft_window_secs` ≤ `scoring.default.accumulation_window_secs`.
- **Payload waves** (`payload_wave: {min_sources, window_secs, cooldown_secs,
  v4_prefix, v6_prefix, flag_file}`, off unless configured): query, base64 and
  Referer payloads and path traversals from at least `min_sources` distinct
  networks (/24, /48) within the window switch on an "under attack" state —
  flag file (default `/run/hiveguard/under_attack_payload`), gauge
  `hiveguard_under_attack{detector="payload_wave"}`, WARN. Whitelisted,
  loopback and private sources never count. Senders are still banned one by
  one; the state is for the web server (see
  `releases/agents-20261128/common/nginx/` for an nginx map that refuses
  injection characters in query strings while the flag exists).
- **Upload directories** (`upload_script_dirs`) and **recon exact paths**
  (`extra_exact_paths`) are described in the table above.
