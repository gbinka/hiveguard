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
| `exact_paths` | normalised path, trailing `/` ignored, case-insensitive, exact | `/mcp /api/mcp /v1/models` |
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
