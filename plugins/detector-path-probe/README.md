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
  `soft_window_secs` equal to `scoring.default.accumulation_window_secs`
  (never shorter: see "Reconnaissance tier, timing" below).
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

## 2026-12-25: agentic tooling, proxy probes, account enumeration

What reaches a host with the binary alone: the agent marks and the account
enumeration below are code, not list entries, so every host gets them. The
new *list* entries (last bullet) reach a host unless it replaced that very
list (`segment_paths`, `exact_paths`, `query_patterns`, `soft_paths`); a host
that only sets `paths` keeps them.

Two words used below. The site **served** a request when it answered 2xx or
304. It **refused** one when it answered a client error other than 429 (we
slowed the client down) and 499 (the client hung up). A redirect or a server
error is neither: `/ship-order` → `/ship-order/` says nothing about who asked.

- **Agent marks** (`agent_marks`, default `true`):
  - ban at once, whatever the site answered: the made-up control request
    agents send before a sweep to learn what a missing page looks like
    (`/zzz-nonexistent-<anything>`, `zzz_nonexistent...`, `notexist-xyz...`,
    `nonexistent-path-<n>`, `nrsplt_baseline_404...`,
    `does-not-exist-raptor...`, `bs-nonexistent-...`, ...). The stem counts at
    the start of a word; the suffix changes from run to run;
  - ban at once, whatever the site answered: what only the frameworks write
    into a path or decoded query: `artex-canary-...`, `artex_write_probe`,
    `/tmp/artex...`, `nonce=artex...`, `zzartx...`, a script **file** named
    `artx-...`/`artx_...`/`artx<digit>...` (`.php`, `.phtml`, `.pht`, `.jsp`,
    `.aspx`, ...; also run with path info or a path parameter:
    `/artx-s.php/x`, `/artx-s.php;x`), and a script inside a first directory
    `zz<digits>` (the staging directory of a documented intrusion:
    `/zz9911b/c.php`; the directory name alone is not a mark). Path and
    query are both looked at: a weaker name in the path does not hide a
    marker in the query;
  - ban at once, **only when refused**: a rare word of the wordlists the
    frameworks ship, as a whole path segment (`/yield-api`, `/renewal-queue`,
    `/ship-order`, ...), and control requests under names a page could carry
    (`raptor-probe...`, `clpz-probe...`, `ptai-ssrf-control`). An application
    that has a page of that name is left alone, and what else is in such a
    request (a traversal, a payload in the query) is still checked;
  - one reconnaissance hit (36 points), only when refused: a generic "is
    there a real 404" request (`nonexistent`, `does-not-exist`, `404_check`
    in the path), however many variants are tried, and, as one more hit, a
    name the frameworks use that ordinary content can carry too
    (`/artx-2000.html`, `/media/.../artx_123456.jpg`, a script in a
    directory called so: `/artx-polska/index.php`, `/media/.../artex_out.jpg`,
    `artex-probe-...`). Served, those are a shop's product pages and never
    count. Chrome's own
    `/.well-known/resource-that-should-not-exist-...` is not one;
  - never a mark: the bare brand name. It is also a company and product
    name, so `/artex-farba.html`, `kartex_outlet_1.jpg` or a search for
    `artx` never match;
  - **open-proxy probes**, ban at once: method `CONNECT`, an absolute-form
    target with a scheme other than http(s), or an absolute-form target for a
    proxy-checker host (`httpbin.org`, `azenv.net`, ...). An absolute-form
    target for any other host that was answered 400/403/404/405/421/444 and
    matches nothing else is one reconnaissance hit, the same one whatever
    the host name (the site's own names in absolute form must not add up to
    a ban).
- **Absolute-form targets** (`GET http://host/.env`) are matched as their
  origin form, in the ban rules and in the reconnaissance tier alike: a
  sweep written as `http://<the site>/readme.html`, `.../?author=1`, ... is
  counted path by path, not as one proxy request. nginx serves them like
  `/.env`, and before this they walked past the prefix and exact lists. `source.file` now also hands every
  detector the origin form (metadata `path`) plus `target_scheme` /
  `target_host`. (`source.syslog` has its own parser and does not do this
  yet.)
- **Account enumeration** (`user_enumeration`, default `true`):
  `?author=N`, `/wp-json/wp/v2/users/N`, `?rest_route=/wp/v2/users/N` and
  filtered user listings (`search=`, `slug=`, `page=`, `offset=`,
  `include=`, `exclude=`) count once **per enumerated value**, so three ids
  are three hits and a ban; before, any number of `?author=N` requests was
  one hit. Values are read the way PHP and WordPress read them, so another
  spelling of the same walk does not fold into one hit:
  - an id is an integer (`0001` is `1`, however many zeros), of `author=`
    only the digits count (`author=3x` is author 3);
  - a parameter name is taken in the case it was sent (`AUTHOR`,
    `REST_ROUTE`, `Include` are other parameters to PHP: they neither count
    nor hide the lower-case one next to them);
  - the query is split on `&` before it is decoded (`x=%26author%3D1` is a
    value of `x`, not an id; the generic `&author=` pattern, which reads the
    decoded query, still counts it once), the last of a repeated parameter
    wins (`author=1&author=7` is 7), PHP's parameter names apply
    (`rest.route`, `rest%20route` are `rest_route`; `author%00` is
    `author`), and a listing filter may be an array (`include[]=3`);
  - PHP stops reading at `max_input_vars` parameters (1000 unless the site
    raised it). A request with more is read both ways, the first 1000 and
    all of them, and both readings are counted;
  - a `rest_route` in the query wins over the route in the path
    (`/wp-json/wp/v2/users/1?rest_route=/wp/v2/users/7` asks for 7), unless
    it is empty or `0` (WordPress then serves the page, not the API); one
    newline after the route is ignored, as WordPress's route patterns
    ignore it (`rest_route=/wp/v2/users/7%0A` asks for 7);
  - `?author=N` counts on **any path** outside `/wp-admin/` and the REST API
    (where `author` filters a list of posts): WordPress redirects to
    `/author/<login>/` from every page that takes the parameter
    (`/category/news/?author=3`, `/page/1/?author=3`), not only from the
    front page. The dashboard and the REST API are told by the whole path
    (`/wp-admin/...`; `/wp-json/...`, `/index.php/wp-json/...`, also behind
    one language segment such as `/en/`): `/search/wp-admin/?author=3` is a
    search page, and WordPress redirects it like any other. A value that is
    mostly text (`author=kowalski 1950`, more than four characters that are
    not digits) counts only when the site **refused** it: redirected, it is
    a search on some other application; refused, it is an id walk a guard
    answered (`author=3aaaaa`, which WordPress reads as 3). (In our logs of
    four hosts every refused or redirected `author=N` came from a scanner.)

  The route a question came by is part of what is counted: a site answers
  under one of `/wp-json/...`, `/index.php/wp-json/...`, `/?rest_route=...`,
  and its editor uses that one; a tool that was refused asks the same
  listing by the others (seen in our logs: five spellings in a row), and
  each is a hit.

  Which answers count:
  - a **REST lookup** when the site **refused** it (a 4xx other than 429 and
    499) and **not with 403**. WordPress answers 403 to a user who is logged
    in but may not see the record (an editor's author blocks, an expired
    nonce) and 401 to an anonymous caller. (An anonymous caller that sends
    any nonce, in `_wpnonce` or in the `X-WP-Nonce` header, gets 403 as
    well, for every id alike and before any lookup: such a walk learns
    nothing and is not counted.) A redirect, 429, 499 or a 5xx
    says nothing about who asked and is not counted: an editor behind a
    failing or rate-limiting backend does not add up. With `_envelope` in
    the query a **served** lookup counts too: WordPress then wraps its
    refusal in HTTP 200;
  - **`?author=N`** when the site refused it or **redirected** it (the
    redirect to `/author/<login>/` is the leak itself). The generic account
    patterns (`/wp-json/wp/v2/users`, `rest_route=/wp/v2/users`, `&author=`)
    count on the same answers;
  - never any other request the site **served** (2xx/304): the block editor
    of a logged-in author (it lists authors with `context=view`, looks them
    up with `context=edit` and filters posts with `author=`), an author
    archive on a site with plain permalinks, a crawler following a link the
    site published. Served, the generic account patterns were two standing
    hits for every editor;
  - never `/wp-json/wp/v2/users/me`: not an enumerated id.

  **Logged-in editors.** WordPress refuses a logged-in editor as well: it
  answers **404** for the author of a post whose account was deleted, before
  it checks who is asking, so three such posts opened in a row looked like a
  walk. A source that the same site (virtual host) **served a dashboard
  screen** to within the last 12 hours is a logged-in user, and none of its
  account questions count. The proof is the site's own answer, HTTP 200 on a
  screen that loads `admin.php` first (`/wp-admin/post.php`, `edit.php`,
  `index.php`, ... ; an anonymous request is sent to the login page), not a
  header or cookie the client sends. The request must ask for the screen
  **letter for letter**, `/wp-admin/<screen>.php` (or under `network/`,
  `user/`) and its query, as a browser does: WordPress serves
  `/search/x/wp-admin/post.php/` to anyone (it is a search), a server with
  PATH_INFO serves `/wp-cron.php/wp-admin/post.php`, and neither is a
  screen; an nginx before 1.21.1 takes a space inside the target and serves
  `/wp-admin/post.php /../../readme.html` as `/readme.html`, so the target
  is the whole of what the log has between the method and the protocol.
  Not a proof either: `admin-ajax.php`, `load-scripts.php`,
  `install.php`, static files, the bare `/wp-admin/` (sites that are not a
  WordPress answer it with a page of their own), a redirect. Limits:
  - a WordPress installed below the root of its site (`/blog/wp-admin/`)
    is not covered: its editors have no proof, and `author=N` on its
    dashboard and REST paths (`/blog/wp-admin/edit.php?author=3`,
    `/site1/wp-json/wp/v2/posts?author=3`) counts when refused or
    redirected, as on any other page;
  - without the virtual host in the log (a source that does not record it)
    the whole log is one site;
  - it is per address: an editor whose address changes between loading the
    editor and its lookups, or a client that only ever speaks REST (an
    application password, no dashboard), has no proof and is counted;
  - the marks live in memory (20 000 at most) and are gone after a restart
    of the daemon until the editor loads a dashboard screen again;
  - the proof is per site, because **a site that answers 200 to every
    path** (an application with a catch-all page; in our logs one such site
    served `/wp-admin/plugins.php` to a scanner 80 times) hands it to
    anyone, for that site only. A challenge page served with HTTP 200
    under the requested address does the same for whoever it challenges: if
    the site behind is a WordPress, serve the challenge with another status
    or keep `/wp-admin/` out of it.

  Two things follow for the site:
  - **Refuse anonymous callers only.** A blanket block of the user endpoints
    (an nginx `location` that returns 404 to everyone, a plugin that removes
    the routes for logged-in users too) makes the author lookups of an
    editor without the proof above look like enumeration. Let logged-in
    users through (cookie `wordpress_logged_in_*`, an `Authorization`
    header) or close the endpoints inside WordPress for users who are not
    logged in. Answer anonymous callers 404 or 401, not 403 (a 403 hides
    them from this rule).
  - **A site that answers enumeration 200 to anyone is not protected by this
    rule**, and nothing is counted. Close the user endpoints first, and
    check every spelling the site answers under: a language prefix
    (`/en/wp-json/...`), `rest_route` in a POST body or with encoded letters
    (an nginx rule sees neither; a filter inside WordPress does).

  Once the endpoints are closed, a crawler that follows the author link of
  a post in the REST API (`_links.author`) or an old `?author=N` address is
  refused like a scanner. One such request is one hit (36 points); three
  different accounts from one address within the window are a ban. In our
  logs crawlers followed one such link in eight days each.

  A served screen of the dashboard (one of the screens above, answered
  2xx/304) is not a reconnaissance hit for what is in its address; redirected
  to the login page it is the one generic hit it always was (none for a
  source with the proof). Files of `/wp-admin/` that anyone is served
  (`load-scripts.php`, `load-styles.php`) are judged like any other path.
- **Reconnaissance tier, timing**: each distinct soft hit of a source draws
  one signal, and the same hit draws the next one only after
  `soft_window_secs`. Keep `soft_window_secs` **equal to** `scoring.default`
  `accumulation_window_secs`. Shorter, one path can count twice (scoring adds
  up every signal inside its window, it does not deduplicate). Much longer
  buys nothing and has a cost: a source is remembered for 32 distinct hits
  per window, and with a window of hours a slow sweep fills that and draws
  no further signals until old ones leave. When 100,000 sources hold a
  reconnaissance hit at once, new sources draw none until some have left
  (the table is swept once a minute). Request text that
  goes into the reason of such a signal is cut to 64 characters and control
  characters are replaced.
- **IPv6**: `detector.scanner_fingerprint` and `detector.ua_rotation` key an
  IPv6 source by its /64, this detector by the address unless
  `ipv6_prefix: 64` is set. Set it: otherwise a scored signal of theirs
  (a cut-off browser identity, 80 points) and a reconnaissance hit of this
  detector (36) never meet in one scoring bucket for an IPv6 source.
- New default list entries: AI-assistant and MCP files (`/.mcp.json`,
  `/.cursor`, `/.cursorrules`, `/.codex`, `/.aider...`, `/.clinerules`,
  `/.windsurfrules`, `/.github/copilot-instructions.md`,
  `/.vscode/mcp.json`, ...), `/.bzr`; exact paths `/xmlrpc`, `/jsonrpc`,
  `/api/tags`, `/v1/chat/completions` (these four only when refused); query
  patterns for out-of-band callback hosts as a URL carries them
  (`.oast.fun`, `.interact.sh`, `webhook.site/`, ...; the bare name typed
  into a search box is not one), SQL shell primitives (`xp_cmdshell`,
  `into outfile`, `load_file(`), unsigned JWT headers, fixed canaries and
  cache-probe parameters of the frameworks (`XSSTest123`, `?rdmncb=`,
  `?k=x9f3c2b7e`, ...), overlong and semicolon traversal (`%c0%ae`, `..;/`,
  `%u002f`), PHP session-file inclusion. MCP discovery (`/sse`, `/mcp/sse`,
  `/.well-known/mcp`) and assistant instruction files in the web root
  (`/CLAUDE.md`, `/AGENTS.md`, `/GEMINI.md`) score as reconnaissance: one
  request may be an assistant acting for a visitor, three different ones are
  a sweep.
